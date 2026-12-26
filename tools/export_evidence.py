"""Save the lab's security data to the repo before you tear the lab down.

Exports incidents, alerts, tampering events and daily event counts from Sentinel into
results/evidence/<date>/, and writes a manifest with the SHA-256 of every file so you can
show later that the evidence has not been changed.

  python tools/export_evidence.py --days 30

Needs SOCLAB_WORKSPACE_ID and an `az login` session.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

QUERIES = {
    "incidents": """
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| project IncidentNumber, Title, Severity, Status, Classification, ClassificationReason,
          Owner, CreatedTime, ClosedTime, AlertIds, Comments, IncidentUrl
| order by IncidentNumber asc""",
    "alerts": """
SecurityAlert
| project TimeGenerated, AlertName, AlertSeverity, CompromisedEntity, Tactics, Techniques,
          SystemAlertId, ExtendedProperties, Entities
| order by TimeGenerated asc""",
    "azure_tampering": """
AzureActivity
| where OperationNameValue endswith "/DELETE" or OperationNameValue has "LOCKS"
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue, _ResourceId
| order by TimeGenerated asc""",
    "daily_event_counts": """
union
  (SecurityEvent | extend Table = "SecurityEvent"),
  (Event | where Source == "Microsoft-Windows-Sysmon" | extend Table = "Sysmon")
| summarize Events = count() by Day = bin(TimeGenerated, 1d), Table, EventID = tostring(EventID)
| order by Day asc, Table asc, EventID asc""",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--days", type=int, default=31)
    parser.add_argument("--out", type=Path, default=Path("results/evidence"))
    args = parser.parse_args()

    ws = os.getenv("SOCLAB_WORKSPACE_ID")
    if not ws:
        print("Set SOCLAB_WORKSPACE_ID (terraform -chdir=infra output -raw workspace_customer_id)")
        return 1

    from triage.sentinel import query_logs

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%MZ")
    folder = args.out / stamp
    folder.mkdir(parents=True, exist_ok=True)
    manifest = {"exported_utc": stamp, "workspace_id": ws, "days": args.days, "files": {}}

    for name, kql in QUERIES.items():
        rows = query_logs(ws, kql, timespan=f"P{args.days}D")
        path = folder / f"{name}.json"
        path.write_text(json.dumps(rows, indent=2, default=str), encoding="utf-8")
        manifest["files"][path.name] = {"rows": len(rows), "sha256": sha256(path), "query": kql.strip()}
        print(f"{name:<20} {len(rows):>6} rows")

    (folder / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Saved to {folder}. Commit it before running terraform destroy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
