import copy

import pytest

from tools.rules import Rule, load_rules, to_sentinel_body, validate_all, validate_rule

RULES = load_rules()


def test_rules_exist():
    assert len(RULES) >= 10


def test_all_rules_valid():
    assert validate_all(RULES) == {}


def test_ids_and_guids_unique():
    assert len({r.id for r in RULES}) == len(RULES)
    assert len({r.guid for r in RULES}) == len(RULES)


def test_guid_is_stable():
    r = RULES[0]
    assert r.guid == Rule(r.path, copy.deepcopy(r.data)).guid


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_sentinel_body_shape(rule):
    body = to_sentinel_body(rule)
    props = body["properties"]
    assert body["kind"] == "Scheduled"
    assert props["displayName"].startswith(f"[{rule.id}]")
    assert all("." not in t for t in props["techniques"]), "Sentinel wants parent technique IDs"
    assert props["entityMappings"]


def test_validator_catches_bad_rule():
    bad = copy.deepcopy(RULES[0].data)
    bad["tactics"] = ["NotATactic"]
    bad["query_period"] = "PT1M"
    bad["entity_mappings"] = [{"entity": "Host", "fields": {"HostName": "NoSuchColumn"}}]
    errors = validate_rule(Rule(RULES[0].path, bad))
    text = " ".join(errors)
    assert "NotATactic" in text
    assert "query_period" in text
    assert "NoSuchColumn" in text
