"""Turn Sentinel incidents (or sample JSON files) into one simple shape the rest of the tool uses."""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path

ENCODED_RE = re.compile(r"(?i)\s[-/]e[a-z]*\s+([A-Za-z0-9+/=]{20,})")


def decode_powershell(command_line: str) -> str | None:
    """Decode a PowerShell -EncodedCommand blob (UTF-16LE Base64). None if there is none."""
    match = ENCODED_RE.search(command_line or "")
    if not match:
        return None
    blob = match.group(1)
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        return raw.decode("utf-16-le", errors="replace").strip("\x00")
    except (ValueError, UnicodeDecodeError):
        return None


def _custom_details(alert_props: dict) -> dict:
    extra = alert_props.get("additionalData") or {}
    for key, value in extra.items():
        if "custom details" in key.lower():
            if isinstance(value, str):
                try:
                    value = json.loads(value)
                except json.JSONDecodeError:
                    return {"raw": value}
            # Sentinel stores each value as a list
            return {k: (v[0] if isinstance(v, list) and len(v) == 1 else v) for k, v in value.items()}
    return {}


def _entity(raw: dict) -> dict:
    props = raw.get("properties", {})
    kind = raw.get("kind", "Unknown")
    keep = {
        "Host": ["hostName", "dnsDomain", "osFamily"],
        "Account": ["accountName", "ntDomain", "upnSuffix"],
        "Ip": ["address"],
        "Process": ["commandLine", "processId"],
        "FileHash": ["algorithm", "hashValue"],
        "File": ["fileName", "directory"],
        "Url": ["url"],
    }.get(kind, [])
    entity = {"kind": kind, "name": props.get("friendlyName", "")}
    entity.update({k: props[k] for k in keep if k in props})
    return entity


def from_sentinel(incident: dict, alerts: list[dict], entities: list[dict]) -> dict:
    p = incident.get("properties", {})
    techniques = set()
    for a in alerts:
        techniques.update(a.get("properties", {}).get("techniques") or [])
    return {
        "source": "sentinel",
        "id": incident.get("name"),
        "number": p.get("incidentNumber"),
        "title": p.get("title"),
        "severity": p.get("severity"),
        "status": p.get("status"),
        "created_utc": p.get("createdTimeUtc"),
        "description": p.get("description", ""),
        "tactics": (p.get("additionalData") or {}).get("tactics", []),
        "techniques": sorted(techniques),
        "alerts": [
            {
                "name": a.get("properties", {}).get("alertDisplayName"),
                "time": a.get("properties", {}).get("timeGenerated"),
                "description": a.get("properties", {}).get("description", ""),
                "custom_details": _custom_details(a.get("properties", {})),
            }
            for a in alerts
        ],
        "entities": [_entity(e) for e in entities],
    }


def load_samples(path: Path) -> list[dict]:
    files = [path] if path.is_file() else sorted(path.glob("*.json"))
    incidents = []
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        data.setdefault("source", "sample")
        incidents.append(data)
    return incidents


def command_lines(incident: dict) -> list[str]:
    lines = [e.get("commandLine", "") for e in incident.get("entities", []) if e.get("kind") == "Process"]
    for a in incident.get("alerts", []):
        cd = a.get("custom_details") or {}
        for key in ("CommandLine", "Detail"):
            if cd.get(key):
                lines.append(str(cd[key]))
    return [line for line in dict.fromkeys(lines) if line]
