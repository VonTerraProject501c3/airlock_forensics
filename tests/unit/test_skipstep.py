"""Skipping a step during a run (task 4I.16): the marker, the terminal, and carving."""

from __future__ import annotations

import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from forensic_analyze import media, skipstep


def test_marker_and_carving(tmp_path: Path) -> None:
    assert not skipstep.requested(tmp_path, "images")
    skipstep.request(tmp_path)
    assert skipstep.requested(tmp_path, "images")
    assert not skipstep.requested(tmp_path, "carve")  # its finds must be screened first
    skipstep.clear(tmp_path)
    assert not skipstep.requested(tmp_path, "images")


def test_the_media_stop_check_raises_for_a_skip(tmp_path: Path) -> None:
    ctx = SimpleNamespace(run_dir=tmp_path, module="images")
    media.check_escalated(ctx)  # nothing asked
    skipstep.request(tmp_path)
    with pytest.raises(skipstep.StepSkipped):
        media.check_escalated(ctx)
    media.check_escalated(SimpleNamespace(run_dir=tmp_path, module="carve"))


def test_typing_s_in_the_run_terminal_asks_for_a_skip(tmp_path: Path) -> None:
    said: list[str] = []
    t = skipstep.listen(tmp_path, said.append, io.StringIO("hello\ns\n"))
    assert t is not None
    t.join(timeout=5)
    assert (tmp_path / skipstep.MARKER).exists() and "Skipping this step" in said[0]
