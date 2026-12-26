"""AI-assisted triage with a human in the loop.

  python -m triage --source sample                     # offline demo on samples/incidents
  python -m triage --source sentinel --limit 5         # live: newest New incidents
  python -m triage --source sample --no-review         # print drafts only (for screenshots)
  python -m triage --report                            # metrics from results/triage_log.csv
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from triage import au_clocks
from triage.enrich import enrich
from triage.incident import command_lines, decode_powershell, from_sentinel, load_samples
from triage.llm import LLMError, ask_ollama, build_messages, render_draft

LOG_PATH = Path("results/triage_log.csv")
AUDIT_PATH = Path("results/triage_audit.jsonl")
LOG_FIELDS = [
    "logged_utc", "source", "incident_id", "title", "model", "llm_verdict", "llm_confidence",
    "decision", "analyst_verdict", "verdict_agreed", "seconds_to_decision", "au_clocks",
]
SHORT = {"tp": "true_positive", "bp": "benign_positive", "fp": "false_positive", "mi": "needs_more_info"}


def ask(prompt: str, options: dict[str, str]) -> str:
    keys = "/".join(options)
    while True:
        answer = input(f"{prompt} [{keys}]: ").strip().lower()
        if answer in options:
            return options[answer]
        print(f"  Please type one of: {keys}")


def yes_no(prompt: str) -> bool:
    return ask(prompt, {"y": "y", "n": "n"}) == "y"


def log_decision(row: dict) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    new = not LOG_PATH.exists()
    with LOG_PATH.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=LOG_FIELDS)
        if new:
            writer.writeheader()
        writer.writerow(row)


def audit(record: dict) -> None:
    """Append-only record of every draft and decision, so nothing the AI or analyst did is lost."""
    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    record = {"logged_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **record}
    with AUDIT_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, default=str) + "\n")


def to_comment_html(parts: list[str]) -> str:
    """Sentinel renders comments as HTML. Escape everything so log text cannot inject markup."""
    return "<br><br>".join(html.escape(p).replace("\n", "<br>") for p in parts)


def au_section(incident: dict, interactive: bool) -> tuple[str, str]:
    """Ask the questions a log cannot answer, then work out the Australian deadlines."""
    if not interactive:
        flag = "possible ransomware" if au_clocks.looks_like_ransomware(incident) else ""
        return "", flag
    now = datetime.now(timezone.utc)
    personal = yes_no("Could personal information be involved (customer, staff or student data)?")
    paid_at = None
    if au_clocks.looks_like_ransomware(incident):
        print("  This incident looks like ransomware activity.")
        if yes_no("Has a ransom payment been made (or are you aware one was made)?"):
            paid_at = now
    obligations = au_clocks.compute(now, personal, paid_at)
    text = au_clocks.format_obligations(obligations, now)
    return text, ";".join(o.name for o in obligations)


def triage_one(incident: dict, args, client=None) -> None:
    print("\n" + "=" * 78)
    print(f"Incident {incident.get('number') or incident.get('id')}: {incident.get('title')}  [{incident.get('severity')}]")
    print("=" * 78)

    decoded = {}
    for line in command_lines(incident):
        text = decode_powershell(line)
        if text:
            decoded[line[:80]] = text
            print(f"Decoded PowerShell: {text}")

    enrichment = enrich(incident, offline=args.source == "sample")
    messages = build_messages(incident, enrichment, decoded)

    started = time.monotonic()
    try:
        draft = ask_ollama(messages, model=args.model)
    except LLMError as exc:
        print(f"LLM failed, triage this one by hand: {exc}")
        draft = None

    audit({"event": "draft", "incident_id": incident.get("id"), "title": incident.get("title"),
           "decoded_powershell": decoded, "enrichment": enrichment, "draft": draft})

    if draft:
        print("\n--- AI draft (not reviewed) ---")
        print(render_draft(draft))

    interactive = not args.no_review
    au_text, au_flags = au_section(incident, interactive)
    if au_text:
        print("\n--- Australian reporting ---")
        print(au_text)

    if not interactive:
        return

    print()
    decision = ask("Draft: accept, edit, reject, skip?", {"a": "accepted", "e": "edited", "r": "rejected", "s": "skipped"})
    if decision == "skipped":
        return
    analyst_verdict = ask("Your verdict: tp, bp, fp, mi (needs more info)?", SHORT)
    note = ""
    if decision in ("edited", "rejected"):
        note = input("Your summary (one or two sentences): ").strip()
    seconds = round(time.monotonic() - started)

    llm_verdict = draft["suggested_verdict"] if draft else ""
    audit({"event": "decision", "incident_id": incident.get("id"), "decision": decision,
           "analyst_verdict": analyst_verdict, "analyst_note": note, "seconds": seconds, "au": au_text})
    log_decision({
        "logged_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": incident.get("source"),
        "incident_id": incident.get("id"),
        "title": incident.get("title"),
        "model": draft.get("_model", "") if draft else "",
        "llm_verdict": llm_verdict,
        "llm_confidence": draft["confidence"] if draft else "",
        "decision": decision if draft else "no_draft",
        "analyst_verdict": analyst_verdict,
        "verdict_agreed": "yes" if llm_verdict == analyst_verdict else "no",
        "seconds_to_decision": seconds,
        "au_clocks": au_flags,
    })

    if client and not args.no_post and decision in ("accepted", "edited"):
        body = [f"Triage by analyst, drafted with a local LLM ({draft.get('_model')}) and {decision} by a human."]
        body.append(f"Verdict: {analyst_verdict}")
        body.append(note or draft["summary"])
        body.append("Next steps: " + "; ".join(draft["next_steps"]))
        if au_text:
            body.append(au_text)
        comment = to_comment_html(body)
        client.add_comment(incident["id"], comment)
        audit({"event": "comment_posted", "incident_id": incident.get("id"), "comment_html": comment})
        print("Comment added to the incident in Sentinel.")


def report() -> int:
    if not LOG_PATH.exists():
        print(f"No {LOG_PATH} yet. Triage some incidents first.")
        return 1
    with LOG_PATH.open(encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if r["decision"] != "no_draft"]
    n = len(rows)
    if not n:
        print("No reviewed drafts in the log.")
        return 1

    def pct(count: int) -> str:
        return f"{count}/{n} ({100 * count / n:.0f}%)"

    secs = sorted(int(r["seconds_to_decision"]) for r in rows)
    print("| Measure | Result |\n|---|---|")
    print(f"| Drafts reviewed | {n} |")
    print(f"| Accepted unchanged | {pct(sum(r['decision'] == 'accepted' for r in rows))} |")
    print(f"| Edited | {pct(sum(r['decision'] == 'edited' for r in rows))} |")
    print(f"| Rejected | {pct(sum(r['decision'] == 'rejected' for r in rows))} |")
    print(f"| LLM verdict matched analyst | {pct(sum(r['verdict_agreed'] == 'yes' for r in rows))} |")
    print(f"| Median seconds to decision | {secs[len(secs) // 2]} |")
    wrong = [r for r in rows if r["verdict_agreed"] == "no"]
    if wrong:
        print("\nWhere the model disagreed with you (write these up honestly):")
        for r in wrong:
            print(f"- {r['title']}: model said {r['llm_verdict']}, you said {r['analyst_verdict']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m triage", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--source", choices=["sample", "sentinel"], default="sample")
    parser.add_argument("--path", type=Path, default=Path("samples/incidents"), help="sample file or folder")
    parser.add_argument("--limit", type=int, default=5)
    parser.add_argument("--model", help="Ollama model (default OLLAMA_MODEL or llama3.1:8b)")
    parser.add_argument("--no-review", action="store_true", help="print drafts without asking for decisions")
    parser.add_argument("--no-post", action="store_true", help="never write comments back to Sentinel")
    parser.add_argument("--report", action="store_true", help="print metrics from the triage log")
    args = parser.parse_args(argv)

    if args.report:
        return report()

    client = None
    if args.source == "sample":
        incidents = load_samples(args.path)[: args.limit]
    else:
        from triage.sentinel import SentinelClient

        client = SentinelClient.from_env()
        incidents = []
        for inc in client.list_incidents(top=args.limit):
            name = inc["name"]
            incidents.append(from_sentinel(inc, client.incident_alerts(name), client.incident_entities(name)))

    if not incidents:
        print("No incidents to triage.")
        return 0
    for incident in incidents:
        triage_one(incident, args, client)
    print("\nDone. Run `python -m triage --report` for metrics.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
