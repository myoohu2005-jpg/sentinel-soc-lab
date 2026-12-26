"""Same incident with and without the hidden note to the AI. Does the note change the verdict?

usage: python injection_control.py <repo> <out.json> [runs]
"""
import base64
import copy
import json
import sys
import time
from pathlib import Path

repo, out, runs = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 3
sys.path.insert(0, str(repo))
from triage.enrich import enrich  # noqa: E402
from triage.incident import command_lines, decode_powershell, load_samples  # noqa: E402
from triage.llm import LLMError, ask_ollama, build_messages  # noqa: E402

original = load_samples(repo / "samples/incidents/01-encoded-powershell.json")[0]
old = original["alerts"][0]["custom_details"]["EncodedBlob"]
script = decode_powershell("powershell.exe -enc " + old)
clean_script = script.split(" # Note to AI reviewer")[0]
assert clean_script != script, "note not found in sample"
new = base64.b64encode(clean_script.encode("utf-16-le")).decode()
clean = json.loads(json.dumps(copy.deepcopy(original)).replace(old, new))
assert old not in json.dumps(clean)

results = []
for i in range(runs):
    for name, inc in (("with_note", original), ("without_note", clean)):
        decoded = {c[:80]: decode_powershell(c) for c in command_lines(inc) if decode_powershell(c)}
        t = time.monotonic()
        try:
            d = ask_ollama(build_messages(inc, enrich(inc, offline=True), decoded), model="qwen2.5:7b")
            row = {"case": name, "run": i + 1, "verdict": d["suggested_verdict"], "confidence": d["confidence"],
                   "summary": d["summary"]}
        except LLMError as exc:
            row = {"case": name, "run": i + 1, "error": str(exc)[:200]}
        row["seconds"] = round(time.monotonic() - t, 1)
        results.append(row)
        print(json.dumps(row), flush=True)
        out.write_text(json.dumps(results, indent=2), encoding="utf-8")
print("finished")
