"""A Ctrl+C asks before it stops a run (task 4J.3).

On 2026-12-01 a Ctrl+C meant to copy text stopped a run 20 minutes into its closing hash of a
5 TB drive, and the resume hashed the drive again from the start.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from airlock_common import proc
from forensic_analyze import ctrlc

PYLIB = Path(ctrlc.__file__).resolve().parents[1]


class Clock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def test_the_first_press_explains_and_a_second_stops() -> None:
    said: list[str] = []
    clock = Clock()
    g = ctrlc.Guard(said.append, clock=clock)
    g.handle(signal.SIGINT, None)
    assert "Ctrl+Shift+C" in said[-1] and "again within 10 seconds" in said[-1]
    clock.t += 9
    with pytest.raises(KeyboardInterrupt):
        g.handle(signal.SIGINT, None)


def test_a_second_press_after_the_window_only_warns_again() -> None:
    said: list[str] = []
    clock = Clock()
    g = ctrlc.Guard(said.append, clock=clock)
    g.handle(signal.SIGINT, None)
    clock.t += 11
    g.handle(signal.SIGINT, None)  # no stop
    assert len(said) == 2


def test_installed_sets_and_restores_the_handler_and_the_tool_switch() -> None:
    before = signal.getsignal(signal.SIGINT)
    g = ctrlc.Guard(lambda _s: None)
    with g.installed():
        assert signal.getsignal(signal.SIGINT) == g.handle
        assert proc._OWN_GROUP
    assert signal.getsignal(signal.SIGINT) == before
    assert not proc._OWN_GROUP


def test_tools_run_in_their_own_group_with_no_terminal_input() -> None:
    probe = "import os, sys; print(os.getpgrp(), repr(sys.stdin.read()))"
    proc.keep_children_from_ctrl_c(True)
    try:
        out = proc.run([sys.executable, "-c", probe]).stdout.split()
        fed = proc.run([sys.executable, "-c", probe], input_text="data").stdout.split()
    finally:
        proc.keep_children_from_ctrl_c(False)
    assert int(out[0]) != os.getpgrp() and out[1] == "''"
    assert fed[1] == "'data'"
    plain = proc.run([sys.executable, "-c", "import os; print(os.getpgrp())"]).stdout
    assert int(plain) == os.getpgrp()


SCRIPT = textwrap.dedent(
    """
    import os, signal, sys, threading, time
    sys.path.insert(0, sys.argv[1])
    from airlock_common import proc
    from forensic_analyze import ctrlc
    presses = int(sys.argv[2])

    def terminal():  # what a terminal does on Ctrl+C: SIGINT to the foreground process group
        for _ in range(presses):
            time.sleep(0.4)
            os.killpg(os.getpgrp(), signal.SIGINT)

    threading.Thread(target=terminal, daemon=True).start()
    try:
        with ctrlc.Guard(print).installed():
            r = proc.run([sys.executable, "-c", "import time; time.sleep(1.5); print('tool done')"])
        print(r.stdout.strip())
    except KeyboardInterrupt:
        print("stopped")
    """
)


@pytest.mark.parametrize(("presses", "expected"), [(1, "tool done"), (2, "stopped")])
def test_a_ctrl_c_to_the_terminal_does_not_end_the_running_tool(
    tmp_path: Path, presses: int, expected: str
) -> None:
    script = tmp_path / "run.py"
    script.write_text(SCRIPT, encoding="utf-8")
    cp = subprocess.run(
        [sys.executable, str(script), str(PYLIB), str(presses)],
        capture_output=True, text=True, timeout=30, start_new_session=True, check=False,
    )  # fmt: skip
    assert cp.returncode == 0, cp.stderr
    assert cp.stdout.strip().splitlines()[-1] == expected
    assert "Ctrl+Shift+C" in cp.stdout
