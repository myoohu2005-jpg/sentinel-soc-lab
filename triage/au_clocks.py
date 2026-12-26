"""Australian reporting clocks for an incident.

Two obligations are tracked:

1. Notifiable Data Breaches scheme (Privacy Act 1988, Part IIIC). If an entity suspects an
   eligible data breach, it must take reasonable steps to finish an assessment within 30 days.
   If the breach is eligible, it must notify the OAIC and affected people as soon as practicable.
   https://www.oaic.gov.au/privacy/notifiable-data-breaches

2. Ransomware payment reporting (Cyber Security Act 2024, Part 3). A reporting business entity
   (annual turnover over A$3 million, or a responsible entity for a critical infrastructure asset)
   that makes, or knows another party made, a ransomware payment must report it to ASD within
   72 hours. See ransomware payment reporting on https://www.cyber.gov.au

This is a study aid for a lab, not legal advice. Check the current rules before relying on it.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

RANSOMWARE_TECHNIQUES = {"T1486", "T1490", "T1489", "T1485"}
RANSOMWARE_WORDS = ("ransom", "shadow cop", "encrypt", "recovery")

OAIC_STEPS = [
    "Contain: stop the breach getting worse (isolate the host, reset exposed credentials)",
    "Assess: work out what personal information was involved and whether serious harm is likely",
    "Notify: if it is an eligible data breach, notify the OAIC and affected individuals",
    "Review: record what happened and what will change to stop it happening again",
]


@dataclass
class Obligation:
    name: str
    deadline: datetime
    basis: str
    action: str

    def remaining(self, now: datetime) -> timedelta:
        return self.deadline - now


def looks_like_ransomware(incident: dict) -> bool:
    techniques = {t.split(".")[0] for t in incident.get("techniques", [])}
    if techniques & RANSOMWARE_TECHNIQUES:
        return True
    text = " ".join([incident.get("title") or "", incident.get("description") or ""]).lower()
    return any(word in text for word in RANSOMWARE_WORDS)


def compute(
    aware_at: datetime,
    personal_info_involved: bool,
    ransom_paid_at: datetime | None = None,
    reporting_business_entity: bool = True,
) -> list[Obligation]:
    obligations: list[Obligation] = []
    if personal_info_involved:
        obligations.append(Obligation(
            name="NDB assessment",
            deadline=aware_at + timedelta(days=30),
            basis="Privacy Act 1988 s26WH: assess a suspected eligible data breach within 30 days",
            action="Finish the assessment. If eligible, notify the OAIC and affected individuals as soon as practicable.",
        ))
    if ransom_paid_at is not None and reporting_business_entity:
        obligations.append(Obligation(
            name="Ransomware payment report",
            deadline=ransom_paid_at + timedelta(hours=72),
            basis="Cyber Security Act 2024 s27: report a ransomware payment to ASD within 72 hours",
            action="Submit the ransomware payment report to ASD through cyber.gov.au.",
        ))
    return obligations


def format_obligations(obligations: list[Obligation], now: datetime) -> str:
    if not obligations:
        return "No Australian reporting clock started for this incident."
    lines = []
    for ob in obligations:
        left = ob.remaining(now)
        hours = left.total_seconds() / 3600
        when = f"{hours:.0f} hours left" if hours < 72 else f"{left.days} days left"
        if hours < 0:
            when = "OVERDUE"
        lines.append(f"- {ob.name}: due {ob.deadline:%Y-%m-%d %H:%M} UTC ({when}). {ob.action}")
        lines.append(f"  Basis: {ob.basis}")
    lines.append("OAIC response steps:")
    lines.extend(f"  {i}. {step}" for i, step in enumerate(OAIC_STEPS, 1))
    return "\n".join(lines)
