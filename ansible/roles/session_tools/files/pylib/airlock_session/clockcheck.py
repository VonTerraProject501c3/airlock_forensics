"""The clock check in the analyst's own time (task 4J.8).

On 2026-12-01 a test laptop's clock was several hours behind UTC, because its hardware
clock holds local time, as Windows keeps it, and Ubuntu reads it as UTC. Session start showed only
UTC and Enter recorded "confirmed, offset 0", so every time AIRLOCK recorded for that run is early
by that much. Comparing the hardware clock with the system clock cannot catch this: both come from
the same wrong source.

The check now asks the analyst's time zone once (remembered on the drive), shows the PC's time in
it, and asks for the time on a trusted clock with no default. A difference of more than
``CONFIRM_SECONDS`` is recorded as the offset; one of whole hours (or quarter hours) is named as
a clock kept in local time. AIRLOCK still never changes the clock.
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from airlock_common import jsonio, paths

# Typed times have a resolution of one minute; anything within two is "right".
CONFIRM_SECONDS = 120.0
ZONE_FILE = "clock-zone.json"
ZONES: tuple[tuple[str, str], ...] = (
    ("America/New_York", "US Eastern"),
    ("America/Chicago", "US Central"),
    ("America/Denver", "US Mountain"),
    ("America/Phoenix", "US Arizona"),
    ("America/Los_Angeles", "US Pacific"),
    ("America/Anchorage", "US Alaska"),
    ("Pacific/Honolulu", "US Hawaii"),
    ("Europe/London", "UK and Ireland"),
    ("Europe/Berlin", "Central Europe"),
    ("UTC", "UTC"),
    ("other", "Another zone: type its name, for example Australia/Sydney"),
)
_TIME = re.compile(r"^\s*(\d{1,2})[:.](\d{2})(?:[:.](\d{2}))?\s*([ap]\.?m\.?)?\s*$", re.IGNORECASE)


def zone(name: str) -> ZoneInfo:
    """The zone ``name`` (an IANA name such as ``America/New_York``); ValueError if unknown."""
    try:
        return ZoneInfo(name.strip())
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(
            f"{name!r} is not a time zone name. Use a name such as America/New_York or "
            "Europe/London"
        ) from exc


def zone_path() -> Path:
    return paths.state_dir() / ZONE_FILE


def remembered_zone() -> str:
    """The zone chosen in an earlier session on this drive, or ""."""
    try:
        name = str(jsonio.load_json(zone_path()).get("zone") or "")
        zone(name)
    except (OSError, ValueError, AttributeError):
        return ""
    return name


def remember_zone(name: str) -> None:
    try:
        zone_path().parent.mkdir(parents=True, exist_ok=True)
        jsonio.dump_json(zone_path(), {"zone": name})
    except OSError:
        pass  # asked again next time


def local_text(when: dt.datetime, name: str) -> str:
    """``when`` (UTC) as the analyst reads it: "09:33 on Wed 2 Dec (EST)"."""
    local = when.astimezone(zone(name))
    return f"{local:%H:%M} on {local:%a} {local.day} {local:%b} ({local:%Z})"


def parse_local(answer: str, name: str, now_utc: dt.datetime) -> dt.datetime:
    """The UTC moment of a time typed in zone ``name`` ("14:05", "2:05 pm", "14:05:30").

    The date is the one, of yesterday, today and tomorrow in that zone, that puts the typed
    time closest to the PC's time, so a clock up to 12 hours off still gives the right day.
    """
    m = _TIME.match(answer)
    if not m:
        raise ValueError(
            f"{answer.strip()!r} is not a time. Type the time your trusted clock shows, as "
            "HH:MM, for example 14:05 or 2:05 pm"
        )
    hour, minute, second = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    if m.group(4):
        if not 1 <= hour <= 12:
            raise ValueError(f"{answer.strip()!r}: with am or pm the hour is 1 to 12")
        hour = hour % 12 + (12 if m.group(4).lower().startswith("p") else 0)
    if hour > 23 or minute > 59 or second > 59:
        raise ValueError(f"{answer.strip()!r} is not a time of day")
    tz = zone(name)
    today = now_utc.astimezone(tz).date()
    candidates = [
        dt.datetime.combine(today + dt.timedelta(days=d), dt.time(hour, minute, second), tz)
        for d in (-1, 0, 1)
    ]
    best = min(candidates, key=lambda c: abs((c - now_utc).total_seconds()))
    return best.astimezone(dt.UTC)


def whole_hours(offset_seconds: float) -> float | None:
    """Hours (to the quarter) when ``offset_seconds`` is a whole number of quarter hours, at
    least one, within the typing resolution: a clock kept in local time. None otherwise."""
    quarters = round(offset_seconds / 900)
    if quarters == 0 or abs(offset_seconds - quarters * 900) > CONFIRM_SECONDS:
        return None
    return quarters / 4


def offset_words(offset_seconds: float) -> str:
    """ "5 hours behind", "3 minutes ahead": how the PC's clock compares with the true time."""
    way = "behind" if offset_seconds > 0 else "ahead of"
    secs = abs(offset_seconds)
    if secs >= 3600 - CONFIRM_SECONDS:
        hours = round(secs / 900) / 4
        amount = f"{hours:g} hour{'s' if hours != 1 else ''}"
    elif secs >= 60:
        amount = f"{round(secs / 60)} minutes"
    else:
        amount = f"{secs:.0f} seconds"
    return f"{amount} {way} the true time"
