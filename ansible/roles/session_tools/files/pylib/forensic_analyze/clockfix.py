"""Correct a finished run's clock from the menu (task 4K.8).

The 2026-12-01 run was recorded on a laptop whose clock is several hours behind (it keeps local
time, 4J.8). ``forensic-analyze --clock-correction RUN_DIR --clock-offset +5h`` records the
correction, but the analyst types no commands: the menu entry "AIRLOCK correct a run's clock"
runs ``forensic-analyze --clock-correction`` with no folder, and this asks instead.

The offset is measured now: the PC's time beside the time a trusted clock shows, typed in the
analyst's zone (remembered from session start). A PC that keeps local time is off by the same
amount every day, so that offset is the one its earlier runs had. Every finished run without a
clock correction is listed; a run is ticked when its own clock check disagrees with this one by
more than the typing resolution (it recorded no offset, or a different one). Nothing is
corrected before the analyst confirms, and the recorded times themselves never change.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from pathlib import Path
from typing import Any

from airlock_common import jsonio, timeutil, ui
from airlock_session import clockcheck

TITLE = "Correct a run's clock"


def runs(output_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    """Finished runs with no clock correction yet, newest first."""
    out = []
    for path in (output_root / "cases").glob("*/*/run.json"):
        try:
            doc = jsonio.load_json(path)
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict) or doc.get("status") != "complete":
            continue
        if any(f.get("kind") == "clock_correction" for f in doc.get("followups") or []):
            continue
        out.append((path.parent, doc))
    out.sort(key=lambda r: str((r[1].get("clock") or {}).get("started_utc") or ""), reverse=True)
    return out


def recorded_offset(doc: dict[str, Any]) -> float | None:
    """The run's own clock check as reference minus system time (the sign of a correction);
    None when it was checked against nothing."""
    clock = doc.get("clock") or {}
    if not clock.get("reference_time") or clock.get("clock_offset_seconds") is None:
        return None
    return -float(clock["clock_offset_seconds"])


def needs(doc: dict[str, Any], offset: float) -> bool:
    """True when the run's own clock check does not already account for ``offset``."""
    own = recorded_offset(doc)
    return own is None or abs(own - offset) > clockcheck.CONFIRM_SECONDS


def rounded(offset: float) -> float:
    """Whole quarter hours when the offset is one (a clock kept in local time), else minutes:
    a typed time is good to a minute, not to the second."""
    hours = clockcheck.whole_hours(offset)
    return hours * 3600 if hours is not None else round(offset / 60) * 60.0


def describe(run_dir: Path, doc: dict[str, Any], zone: str) -> str:
    started = str((doc.get("clock") or {}).get("started_utc") or "")
    try:
        when = clockcheck.local_text(timeutil.parse_iso(started), zone) if zone else started
    except ValueError:
        when = "start not recorded"
    own = recorded_offset(doc)
    check = (
        "clock not checked"
        if own is None
        else "clock checked, right"
        if abs(own) <= clockcheck.CONFIRM_SECONDS
        else f"clock checked, {clockcheck.offset_words(own)}"
    )
    return f"case {run_dir.parent.name}, started {when} by the PC's clock; {check}"


def measure(zone: str, now: Callable[[], dt.datetime] = timeutil.utcnow) -> tuple[float, str]:
    """Ask for the trusted clock's time; (offset in seconds, what was compared)."""
    while True:
        pc = now()
        answer = ui.ask_text(
            TITLE,
            f"The PC's time in {zone}: {clockcheck.local_text(pc, zone)}.\n"
            "Type the time a trusted clock shows now (a phone on network time), as HH:MM:",
        )
        try:
            true = clockcheck.parse_local(answer, zone, pc)
        except ValueError as exc:
            ui.info(TITLE, str(exc))
            continue
        source = ui.ask_text(TITLE, "Where did you read that time?", "phone")
        offset = rounded((true - pc).total_seconds())
        seen = (
            f"on {pc:%Y-%m-%d} the PC's clock read {clockcheck.local_text(pc, zone)} when the "
            f"{source.strip() or 'trusted clock'} read {answer.strip()} ({zone})"
        )
        return offset, seen


def pick_zone() -> str:
    zone = clockcheck.remembered_zone()
    if zone:
        return zone
    zone = ui.ask_choice(TITLE, "Your time zone:", clockcheck.ZONES, default="America/New_York")
    if zone == "other":
        zone = ui.ask_text(TITLE, "The zone's name, for example Australia/Sydney:")
    clockcheck.zone(zone)
    clockcheck.remember_zone(zone)
    return zone


def choose(output_root: Path) -> tuple[list[Path], float, str] | None:
    """The runs to correct, the offset and the reason; None when there is nothing to do or the
    analyst says no."""
    found = runs(output_root)
    if not found:
        ui.info(TITLE, "There is no finished run without a clock correction on this drive.")
        return None
    zone = pick_zone()
    offset, seen = measure(zone)
    if abs(offset) <= clockcheck.CONFIRM_SECONDS:
        ui.info(
            TITLE,
            "The PC's clock is right (within 2 minutes), so its runs need no correction. If a "
            "run was made on another PC, correct it on that PC.",
        )
        return None
    words = clockcheck.offset_words(offset)
    choices = [(d.name, describe(d, doc, zone), needs(doc, offset)) for d, doc in found]
    picked = ui.ask_checklist(
        TITLE,
        f"The PC's clock is {words}. Tick the runs made on this PC with its clock like this; "
        "ticked are those whose own clock check did not find it:",
        choices,
    )
    if not picked:
        return None
    sign = f"{offset / 3600:+g}h" if offset % 900 == 0 else f"{offset / 60:+g}m"
    if not ui.ask_yes_no(
        TITLE,
        f"Record a correction of {sign} on {len(picked)} run(s)? Each run keeps the times it "
        "recorded; its report says to add the correction, and the run is signed again.",
        default=True,
    ):
        return None
    dirs = {d.name: d for d, _ in found}
    reason = f"{seen}: {words}; corrected from the menu"
    return [dirs[name] for name in picked], offset, reason
