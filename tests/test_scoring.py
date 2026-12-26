from datetime import datetime

from tools.navigator_layer import build_layer
from tools.rules import load_rules
from tools.score_detections import score


def sim(tech, start, end):
    return {"technique": tech, "started_utc": start, "finished_utc": end,
            "started": datetime.fromisoformat(start.replace("Z", "+00:00")),
            "finished": datetime.fromisoformat(end.replace("Z", "+00:00"))}


def test_score_matches_alerts_to_simulations():
    sims = [sim("T1053.005", "2026-12-20T01:00:00Z", "2026-12-20T01:00:05Z"),
            sim("T1105", "2026-12-20T01:02:00Z", "2026-12-20T01:02:05Z")]
    alerts = [
        {"TimeGenerated": "2026-12-20T01:14:00Z", "RuleId": "SOC-001", "AlertName": "[SOC-001] x", "SystemAlertId": "a1"},
        {"TimeGenerated": "2026-12-21T09:00:00Z", "RuleId": "SOC-002", "AlertName": "[SOC-002] y", "SystemAlertId": "a2"},
    ]
    results, unexplained = score(sims, alerts)
    by_rule = {r["rule_id"]: r for r in results}
    assert by_rule["SOC-001"]["detected"] == "yes"
    assert by_rule["SOC-001"]["minutes_to_alert"] == 14.0
    assert by_rule["SOC-010"]["detected"] == "no"
    assert [a["SystemAlertId"] for a in unexplained] == ["a2"]


def test_side_effect_alerts_during_simulation_are_not_false_positives():
    sims = [sim("T1110.001-success", "2026-12-20T01:00:00Z", "2026-12-20T01:00:30Z")]
    alerts = [
        {"TimeGenerated": "2026-12-20T01:20:00Z", "RuleId": "SOC-013", "AlertName": "[SOC-013] x", "SystemAlertId": "b1"},
        {"TimeGenerated": "2026-12-20T01:20:00Z", "RuleId": "SOC-003", "AlertName": "[SOC-003] y", "SystemAlertId": "b2"},
    ]
    results, unexplained = score(sims, alerts)
    assert results[0]["rule_id"] == "SOC-013" and results[0]["detected"] == "yes"
    assert unexplained == []


def test_navigator_scores():
    rules = load_rules()
    layer = build_layer(rules, {"SOC-001": True, "SOC-010": False})
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores["T1053.005"] == 2
    assert scores["T1105"] == 1
    assert scores["T1490"] == 0
