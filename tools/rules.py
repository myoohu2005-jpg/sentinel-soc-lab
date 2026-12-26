"""Load detection rules from detections/*.yaml, check them, and turn them into Sentinel API bodies."""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = REPO_ROOT / "detections"

# Stable namespace so a rule ID always maps to the same Sentinel rule GUID
RULE_NAMESPACE = uuid.UUID("6f1c2b0e-4f7a-4a51-9b5e-2d8a1c0e9f33")

SENTINEL_TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
    "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery",
    "LateralMovement", "Collection", "Exfiltration", "CommandAndControl", "Impact",
}
SEVERITIES = {"Informational", "Low", "Medium", "High"}
STATUSES = {"experimental", "tested", "tuned", "disabled"}
ENTITY_IDENTIFIERS = {
    "Host": {"HostName", "FullName", "NetBiosName", "DnsDomain"},
    "Account": {"Name", "FullName", "NTDomain", "Sid", "UPNSuffix"},
    "Process": {"CommandLine", "ProcessId"},
    "IP": {"Address"},
    "Url": {"Url"},
    "File": {"Name", "Directory"},
    "FileHash": {"Algorithm", "Value"},
}
REQUIRED = [
    "id", "name", "description", "severity", "status", "tactics", "techniques",
    "data_sources", "query_frequency", "query_period", "query", "entity_mappings",
    "false_positives", "test",
]

ID_RE = re.compile(r"^SOC-\d{3}$")
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
DURATION_RE = re.compile(r"^P(T(?P<m>\d+)M|T(?P<h>\d+)H|(?P<d>\d+)D)$")


@dataclass
class Rule:
    path: Path
    data: dict

    @property
    def id(self) -> str:
        return self.data["id"]

    @property
    def display_name(self) -> str:
        return f"[{self.data['id']}] {self.data['name']}"

    @property
    def guid(self) -> str:
        return str(uuid.uuid5(RULE_NAMESPACE, self.data["id"]))


def load_rules(directory: Path = DETECTIONS_DIR) -> list[Rule]:
    rules = []
    for path in sorted(directory.glob("*.yaml")):
        with path.open(encoding="utf-8") as fh:
            rules.append(Rule(path=path, data=yaml.safe_load(fh) or {}))
    return rules


def duration_minutes(value: str) -> int:
    match = DURATION_RE.match(value or "")
    if not match:
        raise ValueError(f"not an ISO 8601 duration like PT15M, PT1H or P1D: {value!r}")
    if match.group("m"):
        return int(match.group("m"))
    if match.group("h"):
        return int(match.group("h")) * 60
    return int(match.group("d")) * 1440


def validate_rule(rule: Rule, repo_root: Path = REPO_ROOT) -> list[str]:
    """Return a list of problems. Empty list means the rule is fine."""
    d = rule.data
    errors: list[str] = []

    for key in REQUIRED:
        if key not in d or d[key] in (None, "", []):
            errors.append(f"missing field '{key}'")
    if errors:
        return errors

    if not ID_RE.match(str(d["id"])):
        errors.append(f"id {d['id']!r} must look like SOC-001")
    elif not rule.path.name.startswith(d["id"] + "-"):
        errors.append(f"file name should start with '{d['id']}-'")

    if d["severity"] not in SEVERITIES:
        errors.append(f"severity must be one of {sorted(SEVERITIES)}")
    if d["status"] not in STATUSES:
        errors.append(f"status must be one of {sorted(STATUSES)}")

    for tactic in d["tactics"]:
        if tactic not in SENTINEL_TACTICS:
            errors.append(f"unknown tactic {tactic!r} (use Sentinel names like DefenseEvasion)")
    for tech in d["techniques"]:
        if not TECH_RE.match(str(tech)):
            errors.append(f"technique {tech!r} must look like T1059 or T1059.001")

    try:
        freq = duration_minutes(d["query_frequency"])
        period = duration_minutes(d["query_period"])
        if freq < 5:
            errors.append("query_frequency must be at least PT5M")
        if period < freq:
            errors.append("query_period must be >= query_frequency, or events fall between runs")
        if period > 14 * 1440:
            errors.append("query_period cannot be longer than 14 days")
    except ValueError as exc:
        errors.append(str(exc))

    if d.get("suppression"):
        try:
            duration_minutes(d["suppression"])
        except ValueError as exc:
            errors.append(f"suppression: {exc}")

    query = d["query"]
    if query.count("(") != query.count(")"):
        errors.append("query has unbalanced parentheses")
    if not any(table in query for table in ("SysmonEvent", "SecurityEvent", "AzureActivity")):
        errors.append("query should read SysmonEvent, SecurityEvent or AzureActivity")

    mappings = d["entity_mappings"]
    if len(mappings) > 10:
        errors.append("Sentinel allows at most 10 entity mappings")
    for m in mappings:
        entity = m.get("entity")
        if entity not in ENTITY_IDENTIFIERS:
            errors.append(f"unknown entity type {entity!r}")
            continue
        for ident, column in (m.get("fields") or {}).items():
            if ident not in ENTITY_IDENTIFIERS[entity]:
                errors.append(f"{entity} has no identifier {ident!r}")
            if not re.search(rf"\b{re.escape(str(column))}\b", query):
                errors.append(f"entity column {column!r} does not appear in the query")

    for key, column in (d.get("custom_details") or {}).items():
        if not re.search(rf"\b{re.escape(str(column))}\b", query):
            errors.append(f"custom detail {key!r} uses column {column!r} not found in the query")

    sim = (d["test"] or {}).get("simulation")
    if not sim:
        errors.append("test.simulation is required (path to the script that triggers the rule)")
    elif not (repo_root / sim).exists():
        errors.append(f"test.simulation file not found: {sim}")

    return errors


def validate_all(rules: list[Rule], repo_root: Path = REPO_ROOT) -> dict[str, list[str]]:
    problems = {str(r.path.name): validate_rule(r, repo_root) for r in rules}
    seen: dict[str, str] = {}
    for r in rules:
        rid = r.data.get("id")
        if rid in seen:
            problems[r.path.name].append(f"duplicate id {rid} (also in {seen[rid]})")
        seen[rid] = r.path.name
    return {k: v for k, v in problems.items() if v}


def to_sentinel_body(rule: Rule) -> dict:
    """Build the request body for PUT .../Microsoft.SecurityInsights/alertRules/{guid}."""
    d = rule.data
    parent_techniques = sorted({t.split(".")[0] for t in d["techniques"]})
    entity_mappings = [
        {
            "entityType": m["entity"],
            "fieldMappings": [
                {"identifier": ident, "columnName": col} for ident, col in m["fields"].items()
            ],
        }
        for m in d["entity_mappings"]
    ]
    techniques_line = ", ".join(d["techniques"])
    body = {
        "kind": "Scheduled",
        "properties": {
            "displayName": rule.display_name,
            "description": f"{d['description'].strip()}\n\nATT&CK: {techniques_line}. Source: {rule.path.name}",
            "severity": d["severity"],
            "enabled": d["status"] != "disabled",
            "query": d["query"],
            "queryFrequency": d["query_frequency"],
            "queryPeriod": d["query_period"],
            "triggerOperator": "GreaterThan",
            "triggerThreshold": int(d.get("trigger_threshold", 0)),
            "suppressionDuration": d.get("suppression") or "PT1H",
            "suppressionEnabled": bool(d.get("suppression")),
            "tactics": d["tactics"],
            "techniques": parent_techniques,
            "entityMappings": entity_mappings,
            "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
            "incidentConfiguration": {
                "createIncident": True,
                "groupingConfiguration": {
                    "enabled": True,
                    "reopenClosedIncident": False,
                    "lookbackDuration": "PT5H",
                    "matchingMethod": "AllEntities",
                    "groupByEntities": [],
                    "groupByAlertDetails": [],
                    "groupByCustomDetails": [],
                },
            },
        },
    }
    if d.get("custom_details"):
        body["properties"]["customDetails"] = {k: str(v) for k, v in d["custom_details"].items()}
    return body
