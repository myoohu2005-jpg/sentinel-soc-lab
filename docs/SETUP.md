# Setup guide

Plan for about three weeks. The Sentinel free trial lasts 31 days from the day the workspace
is created, so do Phase 0 and the offline work first, and create the Azure resources only when
you are ready to use them every day.

## Phase 0: on your laptop (no Azure yet, 1 day)

1. Install: Python 3.11+, Git, Terraform 1.6+, Azure CLI, and Ollama (https://ollama.com).
2. Get the code and check it works:
   ```bash
   git clone <your repo url> sentinel-soc-lab && cd sentinel-soc-lab
   python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
   pip install -r requirements-dev.txt
   python tools/validate_rules.py
   pytest -q
   ```
3. Pull a model and run the offline triage demo on the synthetic samples:
   ```bash
   ollama pull llama3.1:8b          # or qwen2.5:7b if your laptop has less RAM
   python -m triage --source sample
   ```
   Sample 01 hides an instruction to the AI inside an encoded PowerShell command. Check that the
   draft still calls it suspicious. If it does not, that is a finding for your write-up.
4. Push the repo to GitHub. The CI workflow should go green.

## Phase 1: build the lab in Azure (1-2 days)

1. Sign in, pick the subscription, and turn on encryption at host (one time, takes a few minutes):
   ```bash
   az login
   az account show --query id -o tsv
   az feature register --namespace Microsoft.Compute --name EncryptionAtHost
   az feature show --namespace Microsoft.Compute --name EncryptionAtHost --query properties.state   # wait for "Registered"
   az provider register --namespace Microsoft.Compute
   ```
   If your subscription type does not allow it, set `encryption_at_host = false` in `terraform.tfvars`.
2. Find your public IP (search "what is my ip") and fill in the variables:
   ```bash
   cp infra/terraform.tfvars.example infra/terraform.tfvars
   # edit: subscription_id, my_ip_cidr (x.x.x.x/32), alert_email
   # leave rdp_access = "none" and protect_data = true
   ```
3. Deploy:
   ```bash
   terraform -chdir=infra init
   terraform -chdir=infra apply
   terraform -chdir=infra output
   ```
4. Prepare and harden the VM. No port needs to be open; this goes through Azure:
   ```bash
   az vm run-command invoke -g rg-soclab -n vm-soclab \
     --command-id RunPowerShellScript --scripts @simulations/setup-vm.ps1 \
     --parameters "InstallAtomicRedTeam=true"
   ```
5. After about 10 minutes, check the data in Sentinel > Logs:
   ```kusto
   SysmonEvent | take 10
   SecurityEvent | summarize count() by EventID
   AzureActivity | take 10
   ```
   If `SysmonEvent` returns rows but `Image` and `CommandLine` are empty, look at one raw record with
   `Event | where Source == "Microsoft-Windows-Sysmon" | take 1 | project EventData` and adjust the
   XML path in `parsers/SysmonEvent.kql`. Then run `terraform apply` again.
6. Check the archive: Storage account (name in `terraform output archive_storage_account`) > Containers.
   Folders named `am-securityevent`, `am-event` and so on appear within an hour.

### If you need the VM desktop

Set `rdp_access = "my_ip"` in `terraform.tfvars`, run `terraform apply`, connect, and set it back to
`"none"` and apply again when you are done. Get the password with
`terraform -chdir=infra output -raw admin_password`. If your home IP changes, update `my_ip_cidr`.

## Phase 2: deploy the detections (half a day)

```bash
cp .env.example .env      # fill in the values, then load them
set -a; source .env; set +a
python tools/deploy_rules.py --dry-run
python tools/deploy_rules.py
```

In Sentinel > Analytics you should see fourteen rules named `[SOC-001]` to `[SOC-014]`.
If a rule fails to deploy, the error message usually names the KQL problem. Fix the YAML and run it again.

### Deploy rules from GitHub Actions (optional, 1 day)

This is what makes the project "detections as code".

1. Create an app registration with a federated credential for your repo:
   Entra ID > App registrations > New. Then Certificates & secrets > Federated credentials >
   GitHub Actions, entity type Environment, environment name `sentinel-lab`.
2. Give it the Microsoft Sentinel Contributor role on the resource group.
3. In GitHub: Settings > Environments > New `sentinel-lab`. Add secrets `AZURE_CLIENT_ID`,
   `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, and variables `SOCLAB_RESOURCE_GROUP`, `SOCLAB_WORKSPACE`.
4. In Settings > Secrets and variables > Actions > Variables, add the repository variable `SENTINEL_DEPLOY_ENABLED` = `true`. The deploy job is skipped without it.
5. Change a rule, push to `main`, and watch the deploy workflow update Sentinel.

## Phase 3: attack, measure, fix (4-6 days)

1. Send the scripts to the VM (they are SHA-256 checked on arrival and refuse to install anywhere else):
   ```bash
   python tools/push_simulations.py
   az vm run-command invoke -g rg-soclab -n vm-soclab --command-id RunPowerShellScript \
     --scripts @build/push-simulations.ps1
   ```
2. Run all the attacks (about 15 minutes):
   ```bash
   az vm run-command invoke -g rg-soclab -n vm-soclab --command-id RunPowerShellScript \
     --scripts "& C:\SOCLab\simulations\run-all.ps1 -PauseSeconds 60"
   ```
   Microsoft Defender will block some steps (LSASS dump, Defender tampering). Leave it on:
   Sysmon still records the attempt, and "detected even though Defender blocked it" is a good result.
   If Defender quarantines a script file itself, note it in your write-up; that is a detection too.
3. Copy the timing log into the repo:
   ```bash
   az vm run-command invoke -g rg-soclab -n vm-soclab --command-id RunPowerShellScript \
     --scripts "Get-Content C:\SOCLab\simulation_log.csv" --query "value[0].message" -o tsv
   ```
   Paste the CSV lines (from the header down) into `results/simulation_log.csv`.
4. Run the cloud tampering test from your laptop. The delete lock should block it, and SOC-014 should still fire:
   ```powershell
   pwsh simulations/cloud/T1562.008.ps1
   ```
   Add a line for it to `results/simulation_log.csv` by hand:
   `T1562.008,cloud/T1562.008.ps1,laptop,<start UTC>,<end UTC>,ok`
5. Wait 30-60 minutes, then score:
   ```bash
   python tools/score_detections.py
   python tools/navigator_layer.py
   ```
6. For every rule that missed: find out why (no data? parser? query too strict?), fix it, redeploy,
   and run that one technique again with `run-all.ps1 -Only T1105`. Write down what you changed.
   Change the rule's `status` from `experimental` to `tested` once it passes.
7. Leave the VM running normally for a day or two and score again. Alerts outside the simulation
   windows are your false positives.

Optional: Atomic Red Team tests give a second opinion on your rules (run them through run-command too).
```powershell
Invoke-AtomicTest T1053.005 -ShowDetailsBrief
Invoke-AtomicTest T1053.005 -TestNumbers 1
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
```

## Phase 4: AI triage on real incidents (2-3 days)

```bash
python -m triage --source sentinel --limit 5
python -m triage --report
```

The model must run on your own machine; the tool refuses any other host so incident data stays local.
Every draft, decision and comment is saved to `results/triage_audit.jsonl`. Commit it.

Review at least 20 incidents. For each one, decide yourself before reading the draft closely,
then record accept, edit or reject. The report shows how often the model agreed with you.

## Phase 5: write it up (2 days)

1. Write 3-5 investigations in `investigations/` using `docs/templates/investigation.md`.
   Good picks: SOC-004 (LSASS), SOC-011 with the Australian clocks, and one false positive.
2. Fill in the Results section of the README with your real numbers.
3. Record a 3-5 minute demo video: an attack runs, the alert fires, the triage tool drafts,
   you approve it, and the comment appears in Sentinel.
4. Take screenshots of the Analytics rules page, one incident, and the ATT&CK Navigator layer.

## Phase 6: save everything, then shut down

1. Save the evidence to the repo and commit it:
   ```bash
   python tools/export_evidence.py --days 31
   git add results && git commit -m "Lab evidence and results"
   ```
2. Remove the delete locks on purpose (this will raise a SOC-014 alert, which is the point),
   then delete the lab:
   ```bash
   # in infra/terraform.tfvars set: protect_data = false
   terraform -chdir=infra apply
   terraform -chdir=infra destroy
   ```
   If you set `archive_immutability_days`, the archive cannot be deleted until that many days have passed.
   Delete it later from the portal.

Keep the repo, screenshots, results and video. They are the portfolio.

## Troubleshooting

| Problem | Check |
|---|---|
| No `SecurityEvent` rows | The Sentinel solution must be on the workspace before the DCR. Run `terraform apply` again. |
| No 4720 or 4625 events | Run `auditpol /get /category:*` through run-command; run `setup-vm.ps1` again. |
| SOC-012 does not fire | Loopback logons may be logged differently. Open RDP for your IP and type 15 wrong passwords instead. |
| Rule deploy returns 400 | Usually a KQL error or an entity column the query does not return. |
| `DefaultAzureCredential` fails | Run `az login` in the same terminal. |
| Ollama is slow | Use a smaller model (`qwen2.5:3b`) and say so in the write-up. |
| `terraform apply` says a table cannot be exported | Remove it from `export_tables` in `terraform.tfvars`. |
| Storage account errors with 403 from your laptop | Your IP changed. Update `my_ip_cidr` and apply. |
| `terraform destroy` fails with "locked" | Set `protect_data = false` and apply first. |
| CI fails on `terraform fmt` | Run `terraform -chdir=infra fmt` and commit. |
| Simulation says "Refusing to run" | You are not on the lab VM. That is the guard working. |
