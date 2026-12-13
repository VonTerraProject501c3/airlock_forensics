"""How the local model falls back when the GPU ai-probe chose cannot be used (task 4I.3).

The analyst chooses, for the current boot: ``cpu`` (the CPU tier: slower, dependable),
``integrated`` (the integrated GPU, if there is one; faster than the CPU, but on some PCs it gave
unreadable answers) or ``off`` (no AI until the next boot). ``forensic-session-start`` asks when
its AI self-test finds that the model did not run on the chosen GPU, or takes
``--ai-fallback``; with no answer the default is ``cpu``.

The choice is kept in ``$AIRLOCK_RUN_DIR/ai-fallback.json`` (tmpfs: it holds for the boot) and read
by ``airlock_ai.serve`` whenever the chosen GPU fails. A missing or unreadable file means ``cpu``.
"""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

from airlock_common import jsonio, paths, timeutil

FILE = "ai-fallback.json"
CHOICES: tuple[str, ...] = ("cpu", "integrated", "off")
DEFAULT = "cpu"
HELP: dict[str, str] = {
    "cpu": "Use the processor: slower, but dependable",
    "integrated": "Use the built-in graphics: faster than the processor, but on some PCs its "
    "answers come out unreadable (every answer is checked and an unreadable one is not used)",
    "off": "Turn the AI off until the next boot: no descriptions, summaries or questions",
}


def path() -> Path:
    return paths.run_dir() / FILE


def load() -> dict[str, Any]:
    """The choice in force: ``{"choice": ..., "source": ...}``; ``cpu``/``default`` if none."""
    with contextlib.suppress(OSError, ValueError):
        doc = jsonio.load_json(path())
        if isinstance(doc, dict) and doc.get("choice") in CHOICES:
            return {"choice": doc["choice"], "source": str(doc.get("source") or "")}
    return {"choice": DEFAULT, "source": "default"}


def chosen() -> bool:
    """True once a choice was saved this boot (the analyst is not asked twice)."""
    return path().is_file()


def save(choice: str, source: str) -> Path:
    """Save ``choice`` for this boot. ``source``: ``analyst``, ``flag`` or ``default``."""
    if choice not in CHOICES:
        raise ValueError(f"unknown AI fallback {choice!r}; use {', '.join(CHOICES)}")
    p = path()
    p.parent.mkdir(parents=True, exist_ok=True)
    jsonio.dump_json(p, {"choice": choice, "source": source, "utc": timeutil.iso()})
    # Read by the model server, which runs as its own user.
    p.chmod(0o644)
    return p
