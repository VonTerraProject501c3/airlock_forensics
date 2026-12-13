"""goss command checks that start a large program set their own timeout (plan 2B.6).

goss gives a command 10 seconds by default and runs a file's checks in parallel. On a USB hard
disk at the first boot, every program is read cold at once: on a 1 TB USB hard disk
(2026-11-21) the venv imports, LibreOffice, vulkaninfo and ai-probe each took about 5 seconds
alone but over 10 together, so provisioning's self-test failed on a sound drive.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
GOSS = REPO / "tests" / "goss"
# Running (not just testing for) a program big enough to load slowly from a cold USB disk.
HEAVY = re.compile(
    r"/bin/python\S* -I -c|soffice --headless|vulkaninfo|llama-server --version|ai-probe --|"
    r"\" --help|\$c\" --help|evidence-hash --|evidence-mount |dotnet |clamscan|yarac? "
)
MIN_MS = 20000  # tools.yaml and hashsets.yaml use 20 s and passed cold on the 1 TB test drive


def _commands() -> list[tuple[str, str, dict]]:
    out = []
    for f in sorted(GOSS.glob("*.yaml")):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        for name, check in (data.get("command") or {}).items():
            out.append((f.name, name, check or {}))
    return out


@pytest.mark.parametrize(("file", "name", "check"), _commands(), ids=lambda v: str(v)[:40])
def test_heavy_commands_set_a_timeout(file: str, name: str, check: dict) -> None:
    if not HEAVY.search(str(check.get("exec", ""))):
        return
    timeout = check.get("timeout")
    assert isinstance(timeout, int) and timeout >= MIN_MS, (
        f"{file}: {name!r} starts a large program but has timeout {timeout!r}; "
        f"set timeout: {MIN_MS} or more (goss's default is 10 s)"
    )


def test_some_heavy_commands_exist() -> None:
    assert sum(1 for _, _, c in _commands() if HEAVY.search(str(c.get("exec", "")))) > 10
