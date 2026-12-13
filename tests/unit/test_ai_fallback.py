"""The analyst's AI fallback for the boot, and what the client says when it is "off" (4I.3)."""

from __future__ import annotations

from pathlib import Path

import pytest

from airlock_ai import fallback, llm
from airlock_common import proc


def test_no_choice_means_the_processor(airlock_env: Path) -> None:
    assert fallback.load() == {"choice": "cpu", "source": "default"}
    assert not fallback.chosen()


def test_a_saved_choice_holds_and_the_server_can_read_it(airlock_env: Path) -> None:
    p = fallback.save("integrated", "analyst")
    assert p.parent == airlock_env / "run"  # tmpfs on the image: it holds for the boot
    assert p.stat().st_mode & 0o777 == 0o644
    assert fallback.load() == {"choice": "integrated", "source": "analyst"}
    assert fallback.chosen()
    with pytest.raises(ValueError, match="unknown AI fallback"):
        fallback.save("gpu0", "flag")
    p.write_text("not json", encoding="utf-8")
    assert fallback.load()["choice"] == "cpu"


@pytest.mark.parametrize(
    ("stdout", "why"),
    [
        ("ActiveState=failed\nExecMainStatus=3\n", "the AI is off for this boot"),
        ("ActiveState=failed\nExecMainStatus=1\n", "stopped with an error"),
        ("ActiveState=activating\nExecMainStatus=0\n", ""),
    ],
)
def test_a_waiting_client_learns_why_the_server_stopped(
    monkeypatch: pytest.MonkeyPatch, stdout: str, why: str
) -> None:
    monkeypatch.setattr(proc, "which", lambda _n: "/bin/systemctl")
    monkeypatch.setattr(proc, "run", lambda *_a, **_k: proc.Result(["systemctl"], 0, stdout, ""))
    got = llm.service_failure()
    assert (why in got) if why else got == ""
