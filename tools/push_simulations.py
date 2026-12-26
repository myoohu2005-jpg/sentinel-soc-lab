"""Package the VM-side scripts into one PowerShell file for `az vm run-command`.

The lab VM has no open inbound ports, so scripts are delivered through the Azure control
plane instead of RDP or file shares. Each file is checked against its SHA-256 on the VM.

  python tools/push_simulations.py
  az vm run-command invoke -g rg-soclab -n vm-soclab --command-id RunPowerShellScript \
      --scripts @build/push-simulations.ps1
"""
from __future__ import annotations

import base64
import hashlib
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SIM_DIR = REPO_ROOT / "simulations"
TARGET = r"C:\SOCLab\simulations"


def build_script(sim_dir: Path = SIM_DIR) -> str:
    files = sorted(p for p in sim_dir.glob("*.ps1"))  # top level only; cloud/ runs on your laptop
    lines = [
        "$ErrorActionPreference = 'Stop'",
        "if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01') { throw 'Refusing to install attack simulations: not the lab VM.' }",
        f"New-Item -ItemType Directory -Force -Path '{TARGET}' | Out-Null",
        "$failed = 0",
    ]
    for f in files:
        data = f.read_bytes()
        digest = hashlib.sha256(data).hexdigest().upper()
        b64 = base64.b64encode(data).decode()
        dest = f"{TARGET}\\{f.name}"
        lines += [
            f"[IO.File]::WriteAllBytes('{dest}', [Convert]::FromBase64String('{b64}'))",
            f"if ((Get-FileHash '{dest}' -Algorithm SHA256).Hash -ne '{digest}') "
            f"{{ Write-Warning 'Hash mismatch: {f.name}'; $failed++ }}",
        ]
    lines += [
        "if ($failed) { throw \"$failed file(s) failed the integrity check\" }",
        f"Write-Host 'Installed {len(files)} scripts to {TARGET} (SHA-256 verified)'",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    out = REPO_ROOT / "build" / "push-simulations.ps1"
    out.parent.mkdir(exist_ok=True)
    script = build_script()
    out.write_text(script, encoding="utf-8")
    print(f"Wrote {out.relative_to(REPO_ROOT)} ({len(script) // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
