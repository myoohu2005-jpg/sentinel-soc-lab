"""Match the simulation log against Sentinel alerts and score every rule.

For each simulated technique it finds the first alert from the matching rule after the
simulation started, and records whether it fired and how many minutes it took.
Alerts that match no simulation are listed as possible false positives to review.

  python tools/score_detections.py --sim-log results/simulation_log.csv
  python tools/score_detections.py --sim-log results/simulation_log.csv --alerts-file alerts.json   # offline

Live mode needs SOCLAB_WORKSPACE_ID (the workspace GUID, `terraform output workspace_customer_id`)
and an `az login` session.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.rules import load_rules  # noqa: E402

ALERT_QUERY = """
SecurityAlert
| where AlertName startswith "[SOC-"
| extend RuleId = extract(@"^\\[(SOC-\\d+)\\]", 1, AlertName)
| project TimeGenerated, RuleId, AlertName, CompromisedEntity, SystemAlertId
| order by TimeGenerated asc
"""


def parse_time(value: str) -> datetime:
    value = value.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def read_sim_log(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    for row in rows:
        row["started"] = parse_time(row["started_utc"])
        row["finished"] = parse_time(row["finished_utc"])
    return rows


def rules_by_simulation() -> dict[str, list[str]]:
    """technique of the simulation script -> rule IDs it should trigger"""
    mapping: dict[str, list[str]] = {}
    for r in load_rules():
        sim = Path(r.data["test"]["simulation"]).stem  # e.g. T1053.005
        mapping.setdefault(sim, []).append(r.id)
    return mapping


def score(sim_rows: list[dict], alerts: list[dict], window_hours: float = 3.0):
    for a in alerts:
        a["time"] = parse_time(str(a["TimeGenerated"]))
    expected = rules_by_simulation()
    results, used = [], set()

    for row in sim_rows:
        for rule_id in expected.get(row["technique"], []):
            start = row["started"] - timedelta(minutes=1)
            end = row["finished"] + timedelta(hours=window_hours)
            hit = next(
                (a for a in alerts if a["RuleId"] == rule_id and start <= a["time"] <= end and a["SystemAlertId"] not in used),
                None,
            )
            if hit:
                used.add(hit["SystemAlertId"])
            results.append({
                "rule_id": rule_id,
                "technique": row["technique"],
                "simulated_utc": row["started_utc"],
                "detected": "yes" if hit else "no",
                "minutes_to_alert": round((hit["time"] - row["started"]).total_seconds() / 60, 1) if hit else "",
                "alert_id": hit["SystemAlertId"] if hit else "",
            })

    # Any alert that no simulation window explains
    unexplained = []
    for a in alerts:
        if a["SystemAlertId"] in used:
            continue
        # Anything during a simulation run is lab activity (one technique can trip several rules)
        in_window = any(
            row["started"] - timedelta(minutes=1) <= a["time"] <= row["finished"] + timedelta(hours=window_hours)
            for row in sim_rows
        )
        if not in_window:
            unexplained.append(a)
    return results, unexplained


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sim-log", type=Path, default=Path("results/simulation_log.csv"))
    parser.add_argument("--alerts-file", type=Path, help="JSON list of alerts instead of querying Sentinel")
    parser.add_argument("--days", type=int, default=7, help="how far back to pull alerts")
    parser.add_argument("--out", type=Path, default=Path("results/detection_results.csv"))
    args = parser.parse_args()

    sim_rows = read_sim_log(args.sim_log)
    if args.alerts_file:
        alerts = json.loads(args.alerts_file.read_text(encoding="utf-8"))
    else:
        from triage.sentinel import query_logs

        ws = os.getenv("SOCLAB_WORKSPACE_ID")
        if not ws:
            print("Set SOCLAB_WORKSPACE_ID (terraform output workspace_customer_id)")
            return 1
        alerts = query_logs(ws, ALERT_QUERY, timespan=f"P{args.days}D")

    results, unexplained = score(sim_rows, alerts)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(results[0].keys()) if results else ["rule_id"])
        writer.writeheader()
        writer.writerows(results)

    detected = sum(1 for r in results if r["detected"] == "yes")
    times = sorted(r["minutes_to_alert"] for r in results if r["minutes_to_alert"] != "")
    median = times[len(times) // 2] if times else "n/a"
    print(f"{'Rule':<9} {'Technique':<11} {'Detected':<9} Minutes")
    for r in results:
        print(f"{r['rule_id']:<9} {r['technique']:<11} {r['detected']:<9} {r['minutes_to_alert']}")
    print(f"\nDetected {detected}/{len(results)} expected alerts. Median time to alert: {median} min")
    print(f"Alerts outside any simulation window (review as possible false positives): {len(unexplained)}")
    for a in unexplained[:20]:
        print(f"  {a['time']:%Y-%m-%d %H:%M} {a['AlertName']} on {a.get('CompromisedEntity', '')}")
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
