# Results

Generated files land here:

| File | Made by |
|---|---|
| `simulation_log.csv` | `simulations/run-all.ps1` on the VM (copy it here) |
| `detection_results.csv` | `python tools/score_detections.py` |
| `attack_navigator_layer.json` | `python tools/navigator_layer.py` |
| `triage_log.csv` | `python -m triage` (one row per decision, for metrics) |
| `triage_audit.jsonl` | `python -m triage` (every AI draft, decision and posted comment, append-only) |
| `evidence/<date>/` | `python tools/export_evidence.py` (incidents, alerts, tampering events, SHA-256 manifest) |

Commit them. Real measured results are the most convincing part of the project.
