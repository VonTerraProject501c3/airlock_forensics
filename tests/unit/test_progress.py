"""Progress inside a step and a heartbeat (task 4I.15).

In the 2026-11-29 review the hash triage step showed "Running malware and hash sets" for a long
time with nothing else, and the analyst could not tell slow from stuck. Steps now report how far
they are and the time left, and a heartbeat speaks when nothing else has.
"""

from __future__ import annotations

import json
from pathlib import Path

from forensic_analyze import progress
from forensic_analyze.api import ModuleContext


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _tracker(tmp_path: Path) -> tuple[progress.Tracker, list[str], Clock]:
    said: list[str] = []
    clock = Clock()
    t = progress.Tracker("Images", said.append, tmp_path / "logs" / "progress.json", clock=clock)
    return t, said, clock


def test_progress_is_said_at_most_every_30_seconds_with_time_left(tmp_path: Path) -> None:
    t, said, clock = _tracker(tmp_path)
    t.update(64, 1000, "pictures")
    assert said == []  # too soon
    clock.t += 10
    t.update(128, 1000, "pictures")
    assert said == []
    clock.t += 25  # 35 s since start; 64 more pictures in 35 s
    t.update(128 + 64, 1000, "pictures")
    (line,) = said
    assert line.strip().startswith("Images: 192 of 1,000 pictures (19%)")
    assert "min left" in line
    rec = json.loads((tmp_path / "logs" / "progress.json").read_text(encoding="utf-8"))
    assert rec["done"] == 192 and rec["total"] == 1000 and rec["step"] == "Images"
    t.update(1000, 1000, "pictures")  # the end is always said
    assert said[-1].strip().startswith("Images: 1,000 of 1,000 pictures (100%)")


def test_the_heartbeat_speaks_when_nothing_else_has(tmp_path: Path) -> None:
    t, said, clock = _tracker(tmp_path)
    assert not t.beat()
    clock.t += 301
    assert t.beat()
    assert said[-1].strip() == "Still working on Images: about 5 min so far."
    clock.t += 100
    assert not t.beat()  # it spoke 100 s ago
    t.update(10, 20, "pictures")
    clock.t += 301
    t.beat()
    assert "Last: Images: 10 of 20 pictures" in said[-1]


def test_the_heartbeat_thread_starts_and_stops(tmp_path: Path) -> None:
    said: list[str] = []
    with progress.Tracker("Timeline", said.append, None, heartbeat_s=0.05) as t:
        t._stop.wait(0.2)
    assert t._thread is not None and not t._thread.is_alive()


def test_a_context_without_a_runner_ignores_progress(tmp_path: Path) -> None:
    ctx = ModuleContext(
        run_id="R", module="m", target=None, run_dir=tmp_path, workdir=tmp_path,  # type: ignore[arg-type]
        options={}, emit=lambda _r: None, tool=None, log=lambda *_a, **_k: None,  # type: ignore[arg-type]
        tool_version=lambda _n: "",
    )  # fmt: skip
    ctx.progress(1, 2, "files")  # no error, nothing printed


def test_minutes_text() -> None:
    assert progress.minutes_text(30) == "about a minute"
    assert progress.minutes_text(600) == "about 10 min"
    assert progress.minutes_text(3 * 3600) == "about 3.0 h"
