"""Build a MITRE ATT&CK Navigator layer showing detection coverage.

Scores:  0 = rule written, not tested yet
         1 = tested, NOT detected
         2 = tested and detected

  python tools/navigator_layer.py                                   # from rules only
  python tools/navigator_layer.py --results results/detection_results.csv

Open https://mitre-attack.github.io/attack-navigator/ -> Open Existing Layer -> upload the JSON.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.rules import load_rules  # noqa: E402


def load_results(path: Path | None) -> dict[str, bool]:
    """rule_id -> detected?"""
    if not path or not path.exists():
        return {}
    with path.open(encoding="utf-8") as fh:
        return {row["rule_id"]: row["detected"].strip().lower() == "yes" for row in csv.DictReader(fh)}


def build_layer(rules, results: dict[str, bool]) -> dict:
    by_technique: dict[str, dict] = {}
    for r in rules:
        rid = r.id
        score = 0 if rid not in results else (2 if results[rid] else 1)
        for tech in r.data["techniques"]:
            entry = by_technique.setdefault(tech, {"score": -1, "rules": []})
            entry["score"] = max(entry["score"], score)
            entry["rules"].append(f"{rid} ({['untested', 'missed', 'detected'][score]})")

    techniques = [
        {
            "techniqueID": tech,
            "score": info["score"],
            "comment": "; ".join(info["rules"]),
            "enabled": True,
            "showSubtechniques": True,
        }
        for tech, info in sorted(by_technique.items())
    ]
    return {
        "name": "Sentinel SOC lab coverage",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "KQL detections in this repo. 0 = untested, 1 = tested but missed, 2 = detected.",
        "techniques": techniques,
        "gradient": {"colors": ["#e6e6e6", "#8c8c8c", "#262626"], "minValue": 0, "maxValue": 2},
        "legendItems": [
            {"label": "Rule written, untested", "color": "#e6e6e6"},
            {"label": "Tested, missed", "color": "#8c8c8c"},
            {"label": "Tested, detected", "color": "#262626"},
        ],
        "hideDisabled": False,
        "layout": {"layout": "side", "showName": True, "showID": True},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--results", type=Path, default=Path("results/detection_results.csv"))
    parser.add_argument("--out", type=Path, default=Path("results/attack_navigator_layer.json"))
    args = parser.parse_args()

    layer = build_layer(load_rules(), load_results(args.results))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(layer, indent=2), encoding="utf-8")
    print(f"Wrote {args.out} with {len(layer['techniques'])} techniques")
    return 0


if __name__ == "__main__":
    sys.exit(main())
