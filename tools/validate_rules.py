"""Check every detection rule. Exit code 1 if any rule has a problem (used in CI)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.rules import load_rules, validate_all  # noqa: E402


def main() -> int:
    rules = load_rules()
    if not rules:
        print("No rules found in detections/")
        return 1
    problems = validate_all(rules)
    for name, errs in problems.items():
        for err in errs:
            print(f"FAIL {name}: {err}")
    ok = len(rules) - len(problems)
    print(f"{ok}/{len(rules)} rules passed validation")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
