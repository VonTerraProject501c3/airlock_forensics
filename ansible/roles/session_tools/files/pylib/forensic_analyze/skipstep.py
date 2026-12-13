"""Skip the step that is running (task 4I.16); the run goes on.

The analyst types ``s`` and Enter in the run's terminal, or runs ``forensic-analyze --skip-step
RUN_DIR`` from another one. Either writes ``<run>/SKIP_STEP``. The step stops at its next
batch (``media.check_escalated``) or, when it is waiting on one long tool, the tool is stopped
through the runner's tool watch. What the step found until then is kept, the report lists it as
skipped by the analyst, and the next step starts. The runner removes the marker before every
step, so a request only ever skips the step that was running.

Carving cannot be skipped once it has started: its finds must be screened before the run can
end, so a request is refused with that reason (stop the whole run with Ctrl+C instead).
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path
from typing import TextIO

MARKER = "SKIP_STEP"
NOT_SKIPPABLE = frozenset({"carve"})
REASON = "skipped by the analyst during the run; what it found until then is kept"
HINT = "type s and Enter to skip this step"


class StepSkipped(RuntimeError):
    """The analyst asked to skip the step that is running."""


def requested(run_dir: Path, module: str) -> bool:
    return module not in NOT_SKIPPABLE and (run_dir / MARKER).exists()


def request(run_dir: Path) -> None:
    (run_dir / MARKER).write_text("skip\n", encoding="utf-8")


def clear(run_dir: Path) -> None:
    (run_dir / MARKER).unlink(missing_ok=True)


def listen(run_dir: Path, say: object, stream: TextIO | None = None) -> threading.Thread | None:
    """Read the run's terminal: ``s`` asks to skip the running step. None without a terminal."""
    src = stream if stream is not None else sys.stdin
    if stream is None and not (src and src.isatty()):
        return None

    def loop() -> None:
        for line in src:
            if line.strip().lower() in ("s", "skip"):
                request(run_dir)
                if callable(say):
                    say("  Skipping this step at its next pause; what it found is kept.")

    t = threading.Thread(target=loop, name="airlock-skip-listener", daemon=True)
    t.start()
    return t
