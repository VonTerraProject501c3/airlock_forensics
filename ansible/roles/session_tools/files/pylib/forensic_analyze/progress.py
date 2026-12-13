"""Progress inside a step, and a heartbeat (task 4I.15), so slow is never mistaken for stuck.

A module reports ``ctx.progress(done, total, unit)`` as it goes (the media steps after each
batch, hash triage after each batch of files). ``Tracker`` prints a line at most every
``EVERY_S`` seconds, with the share done and the time left at the rate so far, and keeps the
latest in ``<run>/logs/progress.json`` for anyone checking from another terminal. Its heartbeat
thread prints "Still working on <step>" when ``HEARTBEAT_S`` seconds pass with nothing printed,
whether or not the module reports progress (the timeline and the file list do not).

Whole-drive reads (task 4J.1: the hash, the image copy and its check) report in bytes, with the
read speed: "Hashing the drive: 1.21 TB of 5.00 TB (24%), 152 MB/s, about 6.8 h left". On the
2026-12-01 run the closing hash took 9 hours with one line on the screen.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from airlock_common import jsonio, timeutil

EVERY_S = 30.0
HEARTBEAT_S = 300.0
SAVE_EVERY_S = 5.0  # progress.json is rewritten at most this often (a hash reports every 4 MiB)


def minutes_text(seconds: float) -> str:
    if seconds < 90:
        return "about a minute"
    minutes = seconds / 60
    if minutes < 90:
        return f"about {round(minutes)} min"
    return f"about {minutes / 60:.1f} h"


def duration_text(seconds: float) -> str:
    """A finished part's time: "12 s" under a minute, else as :func:`minutes_text`."""
    return f"{seconds:.0f} s" if seconds < 60 else minutes_text(seconds)


def size_text(n: float) -> str:
    """Bytes in decimal units, as drive sizes are given: ``5.00 TB``, ``812 GB``, ``4.20 MB``."""
    for unit, scale in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("kB", 1e3)):
        if n >= scale:
            value = n / scale
            return f"{value:.2f} {unit}" if value < 10 else f"{value:.0f} {unit}"
    return f"{n:.0f} bytes"


def read_time_text(size_bytes: int, mb_s: float) -> str:
    """How long reading ``size_bytes`` takes at ``mb_s``: "about 9.3 h"."""
    return minutes_text(size_bytes / 1e6 / mb_s) if mb_s > 0 else "an unknown time"


class Tracker:
    """Progress and heartbeat for one step; ``say`` prints a line for the analyst."""

    def __init__(
        self,
        title: str,
        say: Callable[[str], None],
        record: Path | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        every_s: float = EVERY_S,
        heartbeat_s: float = HEARTBEAT_S,
    ) -> None:
        self.title, self.say, self.record, self.clock = title, say, record, clock
        self.every_s, self.heartbeat_s = every_s, heartbeat_s
        self.started = clock()
        self.last_said = self.started
        self.last_saved = float("-inf")
        self.first: tuple[float, int] | None = None
        self.last: dict[str, Any] = {}
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def update(self, done: int, total: int, unit: str = "files") -> None:
        now = self.clock()
        with self._lock:
            if self.first is None:
                self.first = (now, done)
            left = ""
            speed = ""
            t0, d0 = self.first
            if done > d0 and now > t0:
                rate = (done - d0) / (now - t0)
                if total:
                    left = f", {minutes_text((total - done) / rate)} left"
                if unit == "bytes":
                    speed = f", {rate / 1e6:.0f} MB/s"
            pct = f" ({100 * done // total}%)" if total else ""
            if unit == "bytes":
                amount = f"{size_text(done)} of {size_text(total)}" if total else size_text(done)
            else:
                amount = f"{done:,} of {total:,} {unit}"
            line = f"{self.title}: {amount}{pct}{speed}{left}"
            self.last = {"step": self.title, "done": done, "total": total, "unit": unit,
                         "line": line, "utc": timeutil.iso()}  # fmt: skip
            finished = bool(total and done >= total)
            said = False
            if now - self.last_said >= self.every_s or finished:
                self.last_said = now
                self.say(f"  {line}")
                said = True
            if said or now - self.last_saved >= SAVE_EVERY_S:
                self.last_saved = now
                self._save()

    def note(self, line: str) -> None:
        """Say ``line`` now (a part of the phase is done); the heartbeat repeats it as "Last"."""
        with self._lock:
            self.last_said = self.clock()
            self.last = {"step": self.title, "line": line, "utc": timeutil.iso()}
            self.say(f"  {line}")

    def restart(self, title: str) -> None:
        """Go on as a new phase (a copy, then its check): new title, rate and time left."""
        with self._lock:
            self.title = title
            self.started = self.last_said = self.clock()
            self.first = None
            self.last = {}

    def _save(self) -> None:
        if self.record is None:
            return
        try:
            self.record.parent.mkdir(parents=True, exist_ok=True)
            jsonio.dump_json(self.record, self.last)
        except OSError:
            pass

    def beat(self) -> bool:
        """Say "still working" when nothing was said for ``heartbeat_s``; True if it spoke."""
        now = self.clock()
        with self._lock:
            if now - self.last_said < self.heartbeat_s:
                return False
            self.last_said = now
            extra = f" Last: {self.last['line']}." if self.last else ""
            self.say(f"  Still working on {self.title}: {minutes_text(now - self.started)} so "
                     f"far.{extra}")  # fmt: skip
            return True

    def __enter__(self) -> Tracker:
        def loop() -> None:
            while not self._stop.wait(min(30.0, self.heartbeat_s)):
                self.beat()

        self._thread = threading.Thread(target=loop, name="airlock-heartbeat", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
