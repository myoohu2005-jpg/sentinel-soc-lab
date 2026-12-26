"""Tests for the lab's own safety controls."""
import json
from pathlib import Path

import pytest

from tools.push_simulations import build_script
from triage import cli
from triage.llm import LLMError, check_local_host

SIM_DIR = Path("simulations")


@pytest.mark.parametrize("script", sorted(SIM_DIR.glob("T*.ps1")), ids=lambda p: p.name)
def test_every_simulation_has_the_lab_guard(script):
    text = script.read_text(encoding="utf-8")
    assert "SOCLAB-WIN01" in text and "throw" in text
    guard = text.index("SOCLAB-WIN01")
    first_action = min(i for i in (text.find("if ($Cleanup)"), len(text)) if i >= 0)
    assert guard < first_action, "guard must run before anything else"


def test_run_all_has_the_lab_guard():
    assert "SOCLAB-WIN01" in (SIM_DIR / "run-all.ps1").read_text(encoding="utf-8")


def test_push_bundle_is_guarded_and_hash_checked():
    script = build_script()
    assert script.index("SOCLAB-WIN01") < script.index("WriteAllBytes")
    assert script.count("WriteAllBytes") == script.count("Get-FileHash")
    assert "cloud" not in script  # laptop-only scripts are never sent to the VM


@pytest.mark.parametrize("host", ["http://localhost:11434", "http://127.0.0.1:11434", "http://[::1]:11434"])
def test_local_llm_allowed(host, monkeypatch):
    monkeypatch.delenv("SOCLAB_ALLOW_REMOTE_LLM", raising=False)
    check_local_host(host)


def test_remote_llm_refused_unless_allowed(monkeypatch):
    monkeypatch.delenv("SOCLAB_ALLOW_REMOTE_LLM", raising=False)
    with pytest.raises(LLMError):
        check_local_host("http://10.0.0.9:11434")
    monkeypatch.setenv("SOCLAB_ALLOW_REMOTE_LLM", "1")
    check_local_host("http://10.0.0.9:11434")


def test_comment_html_is_escaped():
    out = cli.to_comment_html(['<img src=x onerror=alert(1)>', "line1\nline2"])
    assert "<img" not in out
    assert "&lt;img" in out
    assert "line1<br>line2" in out


def test_audit_log_appends(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "AUDIT_PATH", tmp_path / "audit.jsonl")
    cli.audit({"event": "a"})
    cli.audit({"event": "b"})
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    assert [json.loads(x)["event"] for x in lines] == ["a", "b"]
    assert all("logged_utc" in json.loads(x) for x in lines)


def test_terraform_defaults_are_closed():
    variables = Path("infra/variables.tf").read_text()
    main = Path("infra/main.tf").read_text()
    assert 'default     = "none"' in variables  # no inbound access by default
    assert "deny-all-other-inbound" in main
    assert "deny-outbound-attack-ports" in main
    protection = Path("infra/data_protection.tf").read_text()
    assert "CanNotDelete" in protection
    assert "shared_access_key_enabled         = false" in protection
