"""Run external tools with argument lists only (never a shell) and record what ran."""

from __future__ import annotations

import shlex
import shutil
import signal
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

# Task 4J.3: while a forensic-analyze run is going, the tools it starts run in their own process
# group with no terminal input, so a Ctrl+C in the run's terminal reaches only forensic-analyze,
# which asks before stopping. Off by default; see keep_children_from_ctrl_c.
_OWN_GROUP = False


def keep_children_from_ctrl_c(on: bool = True) -> None:
    """Start later tools in their own process group, so the terminal's Ctrl+C does not reach
    them; their standard input is /dev/null unless ``input_text`` is given."""
    global _OWN_GROUP  # noqa: PLW0603 - one switch for the whole process
    _OWN_GROUP = on


class ToolError(RuntimeError):
    """A tool exited non-zero, timed out, or was missing."""


# What a tool's exit status says when one of the sandbox's limits ended it (task 4M.1): 128 +
# the signal number through bwrap, the negative signal number when the tool was the direct child.
_LIMIT_EXITS = {
    signal.SIGXCPU: "it used more processor time than its limit",
    signal.SIGKILL: "it was killed, most likely for using more memory than its limit",
    signal.SIGTERM: "it was stopped, most likely with a process that broke the memory limit",
}


def exit_note(returncode: int) -> str:
    """Why a tool most likely ended with this status when a limit stopped it, or ``""``."""
    signum = -returncode if returncode < 0 else returncode - 128
    for sig, why in _LIMIT_EXITS.items():
        if signum == int(sig):
            return why
    return ""


def exit_text(returncode: int, stderr: str = "") -> str:
    """``exit N: <last line of stderr>`` with the limit that ended the tool, when one did."""
    lines = [ln for ln in (stderr or "").strip().splitlines() if ln.strip()]
    last = lines[-1][:200] if lines else "no output"
    why = exit_note(returncode)
    return f"exit {returncode} ({why}): {last}" if why else f"exit {returncode}: {last}"


@dataclass
class Result:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    command_line: str = field(init=False)

    def __post_init__(self) -> None:
        self.command_line = shlex.join(self.argv)


def run(
    argv: Sequence[str],
    *,
    check: bool = True,
    timeout: float | None = None,
    input_text: str | None = None,
    env: Mapping[str, str] | None = None,
    cwd: str | Path | None = None,
    stdout_path: str | Path | None = None,
) -> Result:
    """Run ``argv`` without a shell. ``stdout_path`` streams stdout to a file instead of memory."""
    args = [str(a) for a in argv]
    if not args:
        raise ValueError("empty argv")
    group: dict[str, object] = {}
    if _OWN_GROUP:
        group["process_group"] = 0
        if input_text is None:
            group["stdin"] = subprocess.DEVNULL
    try:
        if stdout_path is not None:
            with open(stdout_path, "wb") as out:
                cp = subprocess.run(
                    args,
                    stdout=out,
                    stderr=subprocess.PIPE,
                    timeout=timeout,
                    input=None if input_text is None else input_text.encode(),
                    env=None if env is None else dict(env),
                    cwd=cwd,
                    check=False,
                    **group,  # type: ignore[arg-type]
                )
            stdout = ""
            stderr = cp.stderr.decode("utf-8", "replace")
        else:
            cp = subprocess.run(
                args,
                capture_output=True,
                timeout=timeout,
                input=input_text,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=None if env is None else dict(env),
                cwd=cwd,
                check=False,
                **group,  # type: ignore[arg-type]
            )
            stdout, stderr = cp.stdout, cp.stderr
    except FileNotFoundError as exc:
        raise ToolError(f"{args[0]}: not installed or not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"{args[0]}: timed out after {timeout} s") from exc
    res = Result(args, cp.returncode, stdout, stderr)
    if check and cp.returncode != 0:
        last = (stderr.strip().splitlines() or [""])[-1]
        raise ToolError(f"{args[0]} exited {cp.returncode}: {last}")
    return res


def which(name: str) -> str | None:
    return shutil.which(name)
