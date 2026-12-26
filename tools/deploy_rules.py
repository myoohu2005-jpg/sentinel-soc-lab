"""Deploy detections/*.yaml to Microsoft Sentinel as scheduled analytics rules.

Idempotent: each rule ID maps to a fixed GUID, so running it again updates rules in place.

  python tools/deploy_rules.py --dry-run            # print the API bodies, change nothing
  python tools/deploy_rules.py                      # deploy all rules
  python tools/deploy_rules.py --only SOC-004       # deploy one rule
  python tools/deploy_rules.py --delete SOC-001     # delete one rule (tamper test)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.rules import load_rules, to_sentinel_body, validate_all  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="print request bodies and exit")
    parser.add_argument("--only", nargs="*", help="rule IDs to deploy, e.g. SOC-001 SOC-004")
    parser.add_argument("--delete", metavar="RULE_ID", help="delete one rule (used by the SOC-014 tamper test)")
    args = parser.parse_args()

    rules = load_rules()
    problems = validate_all(rules)
    if problems:
        print("Fix validation errors first (python tools/validate_rules.py)")
        return 1
    if args.only:
        rules = [r for r in rules if r.id in set(args.only)]

    if args.dry_run:
        for r in rules:
            print(f"--- {r.display_name}  (rule GUID {r.guid})")
            print(json.dumps(to_sentinel_body(r), indent=2))
        return 0

    from triage.sentinel import SentinelClient

    client = SentinelClient.from_env()
    if args.delete:
        target = next((r for r in load_rules() if r.id == args.delete), None)
        if not target:
            print(f"No rule {args.delete}")
            return 1
        try:
            client.delete_alert_rule(target.guid)
            print(f"Deleted {target.display_name}")
        except RuntimeError as exc:
            print(f"Delete refused (a delete lock does this when protect_data = true): {exc}")
        return 0

    failed = 0
    for r in rules:
        try:
            client.put_alert_rule(r.guid, to_sentinel_body(r))
            print(f"OK   {r.display_name}")
        except RuntimeError as exc:
            failed += 1
            print(f"FAIL {r.display_name}\n     {exc}")
    print(f"{len(rules) - failed}/{len(rules)} rules deployed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
