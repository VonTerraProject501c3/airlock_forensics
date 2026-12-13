"""Answers ``forensic-analyze`` reuses instead of asking again (task 4C.1; decision log 2026-11-24).

* From this boot's session log (``forensic-session-start``): the authority acknowledgement for the
  drives used in the session, the clock check, and the write-blocker answer. Only a session
  started since this boot counts: after a reboot the clock and the attached drives may differ.
  A write-blocker answer of ``unknown`` ("not sure, or no evidence drive yet") is not reused.
* From the newest earlier run under the output folder: the case details (examiner, agency, case
  ID, authority reference), offered once as "same as last time?".
* Unfinished runs under the output folder (``running``, ``stopped`` or ``incomplete``), offered
  for ``--resume`` before a new run is set up.

Every reused answer is recorded in ``run.json`` with ``via: session`` and the time of the
original answer, so the record shows where it came from.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from airlock_common import jsonio, sessionlog, timeutil

SESSION_TOOL = "forensic-session-start"
RESUMABLE = ("running", "stopped", "incomplete")
CASE_KEYS = ("examiner", "agency", "case_id", "authority_ref")


def boot_time() -> dt.datetime | None:
    """When this boot started (``btime`` in ``/proc/stat``), or None if it cannot be read."""
    try:
        for line in Path("/proc/stat").read_text(encoding="ascii").splitlines():
            if line.startswith("btime "):
                return dt.datetime.fromtimestamp(int(line.split()[1]), tz=dt.UTC)
    except (OSError, ValueError):
        return None
    return None


def session_answers() -> dict[str, dict[str, Any]]:
    """The newest session-start answers of this boot: keys ``authority``, ``clock``, ``blocker``."""
    path = sessionlog.current_path()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    booted = boot_time()
    found: dict[str, dict[str, Any]] = {}
    started = False
    for raw in lines:
        try:
            rec = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(rec, dict) or rec.get("tool") != SESSION_TOOL:
            continue
        event = rec.get("event")
        if event == "session_start":
            try:
                ts = timeutil.parse_iso(str(rec.get("ts")))
            except ValueError:
                continue
            started = booted is None or ts >= booted
            found = {}
        elif not started:
            continue
        elif event == "authority_ack" and rec.get("acknowledged"):
            found["authority"] = rec
        elif event == "clock_check" and rec.get("status") in ("confirmed", "reference_entered"):
            found["clock"] = rec
        elif event == "write_blocker" and rec.get("answer") in ("yes", "no"):
            found["blocker"] = rec
    return found


def _runs(output_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    out: list[tuple[Path, dict[str, Any]]] = []
    for path in (output_root / "cases").glob("*/*/run.json"):
        try:
            doc = jsonio.load_json(path)
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict):
            out.append((path.parent, doc))
    out.sort(key=lambda item: (item[0] / "run.json").stat().st_mtime, reverse=True)
    return out


def last_case(output_root: Path) -> dict[str, str]:
    """Case details of the newest run under ``output_root``; empty if there is none."""
    for _dir, doc in _runs(output_root):
        case = doc.get("case")
        if isinstance(case, dict) and case.get("case_id"):
            return {k: str(case.get(k) or "") for k in CASE_KEYS}
    return {}


def unfinished(output_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    """Runs that can be resumed, newest first."""
    return [(d, doc) for d, doc in _runs(output_root) if doc.get("status") in RESUMABLE]


def describe_run(run_dir: Path, doc: dict[str, Any]) -> str:
    mods = doc.get("modules") or []
    done = sum(1 for m in mods if isinstance(m, dict) and m.get("status") in ("ok", "skipped"))
    planned = len((doc.get("plan") or {}).get("planned") or []) or len(mods)
    target = (doc.get("config") or {}).get("target", "?")
    return (
        f"{run_dir.name} of case {run_dir.parent.name} on {target}: {doc.get('status')}, "
        f"{done} of {planned} steps done"
    )
