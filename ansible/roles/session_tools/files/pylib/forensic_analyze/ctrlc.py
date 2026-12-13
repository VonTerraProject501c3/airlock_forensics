"""Ctrl+C asks before stopping a run (task 4J.3).

On 2026-12-01 the analyst pressed Ctrl+C to copy text from the run's terminal, as in most other
programs, and stopped a run 20 minutes into its closing hash; the resume hashed the drive again
from the start. While a run is going, the first Ctrl+C now only says how to copy (Ctrl+Shift+C in
GNOME Terminal) and how to stop; a second within ``WINDOW_S`` seconds stops the run, which
records the stop and can be resumed. The tools the run starts are kept out of the terminal's
Ctrl+C (``proc.keep_children_from_ctrl_c``; sandboxed tools already run in their own session),
so the first press does not end the tool that was running.
"""

from __future__ import annotations

import contextlib
import signal
import threading
import time
from collections.abc import Callable, Iterator
from types import FrameType

from airlock_common import proc

WINDOW_S = 10.0
COPY_HINT = (
    "To copy text from this window, select it and press Ctrl+Shift+C. Ctrl+C asks before it "
    "stops the run."
)
FIRST = (
    "Ctrl+C: to copy text, use Ctrl+Shift+C. To stop the run, press Ctrl+C again within "
    f"{WINDOW_S:.0f} seconds; otherwise it goes on. A stopped run can be resumed."
)


class Guard:
    """The run's SIGINT handler: the first press warns, a second within the window stops."""

    def __init__(
        self,
        say: Callable[[str], None],
        *,
        window_s: float = WINDOW_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.say, self.window_s, self.clock = say, window_s, clock
        self.first: float | None = None

    def handle(self, _signum: int, _frame: FrameType | None) -> None:
        now = self.clock()
        if self.first is not None and now - self.first <= self.window_s:
            raise KeyboardInterrupt
        self.first = now
        self.say(f"\n  {FIRST}")

    @contextlib.contextmanager
    def installed(self) -> Iterator[Guard]:
        """Install the handler for the block (main thread only) and keep tools out of Ctrl+C."""
        if threading.current_thread() is not threading.main_thread():
            yield self
            return
        old = signal.signal(signal.SIGINT, self.handle)
        proc.keep_children_from_ctrl_c(True)
        try:
            yield self
        finally:
            proc.keep_children_from_ctrl_c(False)
            signal.signal(signal.SIGINT, old)
