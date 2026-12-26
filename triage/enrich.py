"""Optional IOC enrichment with AbuseIPDB (IPs) and VirusTotal (file hashes).

Keys come from ABUSEIPDB_API_KEY and VIRUSTOTAL_API_KEY. With no key, that lookup is skipped.
Results are cached in .cache/enrichment.json so the free-tier limits last.
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path

import requests

CACHE = Path(".cache/enrichment.json")


def _load_cache() -> dict:
    if CACHE.exists():
        return json.loads(CACHE.read_text(encoding="utf-8"))
    return {}


def _save_cache(cache: dict) -> None:
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    CACHE.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global


def abuseipdb(ip: str, key: str) -> dict:
    resp = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=20,
    )
    resp.raise_for_status()
    d = resp.json()["data"]
    return {
        "abuse_confidence": d.get("abuseConfidenceScore"),
        "country": d.get("countryCode"),
        "isp": d.get("isp"),
        "total_reports": d.get("totalReports"),
    }


def virustotal(file_hash: str, key: str) -> dict:
    resp = requests.get(
        f"https://www.virustotal.com/api/v3/files/{file_hash}",
        headers={"x-apikey": key},
        timeout=20,
    )
    if resp.status_code == 404:
        return {"found": False}
    resp.raise_for_status()
    attrs = resp.json()["data"]["attributes"]
    stats = attrs.get("last_analysis_stats", {})
    return {
        "found": True,
        "malicious": stats.get("malicious"),
        "suspicious": stats.get("suspicious"),
        "name": attrs.get("meaningful_name"),
    }


def enrich(incident: dict, offline: bool = False) -> dict:
    """Return {"ips": {...}, "hashes": {...}, "notes": [...]}."""
    out: dict = {"ips": {}, "hashes": {}, "notes": []}
    ips = {e.get("address") for e in incident.get("entities", []) if e.get("kind") == "Ip" and e.get("address")}
    hashes = {e.get("hashValue") for e in incident.get("entities", []) if e.get("kind") == "FileHash" and e.get("hashValue")}

    for ip in sorted(ips):
        if not is_public_ip(ip):
            out["ips"][ip] = {"note": "private, loopback or reserved address; not looked up"}
    public_ips = sorted(ip for ip in ips if is_public_ip(ip))

    if offline:
        if public_ips or hashes:
            out["notes"].append("offline mode: enrichment skipped")
        return out

    cache = _load_cache()
    ip_key, vt_key = os.getenv("ABUSEIPDB_API_KEY"), os.getenv("VIRUSTOTAL_API_KEY")

    for ip in public_ips:
        if not ip_key:
            out["notes"].append("no ABUSEIPDB_API_KEY; IP reputation skipped")
            break
        cache_key = f"ip:{ip}"
        try:
            cache[cache_key] = cache.get(cache_key) or abuseipdb(ip, ip_key)
            out["ips"][ip] = cache[cache_key]
        except requests.RequestException as exc:
            out["ips"][ip] = {"error": str(exc)[:120]}

    for h in sorted(hashes):
        if not vt_key:
            out["notes"].append("no VIRUSTOTAL_API_KEY; hash reputation skipped")
            break
        cache_key = f"hash:{h}"
        try:
            cache[cache_key] = cache.get(cache_key) or virustotal(h, vt_key)
            out["hashes"][h] = cache[cache_key]
        except requests.RequestException as exc:
            out["hashes"][h] = {"error": str(exc)[:120]}

    _save_cache(cache)
    return out
