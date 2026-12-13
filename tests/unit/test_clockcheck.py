"""The clock check in the analyst's own time, and clock corrections (task 4J.8).

On 2026-12-01 a test laptop's clock was several hours behind UTC (its hardware clock holds
local time, as Windows keeps it) and Enter recorded it as "confirmed, offset 0", so every time
AIRLOCK recorded for that run is early by that much.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from airlock_session import clockcheck
from evidence_report import render
from forensic_analyze import case as case_mod

UTC = dt.UTC


def test_a_typed_time_is_read_in_the_analysts_zone() -> None:
    now = dt.datetime(2026, 12, 2, 14, 18, 30, tzinfo=UTC)  # 09:18 in New York
    got = clockcheck.parse_local("09:18", "America/New_York", now)
    assert got == dt.datetime(2026, 12, 2, 14, 18, tzinfo=UTC)
    assert clockcheck.parse_local("9:18 am", "America/New_York", now) == got
    assert clockcheck.parse_local("2:05 PM", "UTC", now) == dt.datetime(
        2026, 12, 2, 14, 5, tzinfo=UTC
    )
    for bad in ("", "now", "25:00", "13:00 pm", "9:61"):
        with pytest.raises(ValueError):
            clockcheck.parse_local(bad, "UTC", now)


def test_a_clock_on_local_time_gives_five_hours() -> None:
    """A PC's clock held local time and was read as UTC: it said 06:13 "UTC" while the
    analyst's phone said 06:13 in a zone five hours behind UTC (11:13 UTC)."""
    pc = dt.datetime(2026, 12, 2, 6, 13, tzinfo=UTC)
    ref = clockcheck.parse_local("06:13", "America/New_York", pc)
    offset = (ref - pc).total_seconds()
    assert offset == 5 * 3600
    assert clockcheck.whole_hours(offset) == 5.0
    assert clockcheck.offset_words(offset) == "5 hours behind the true time"


def test_the_nearest_day_is_taken_across_midnight() -> None:
    now = dt.datetime(2026, 12, 2, 23, 55, tzinfo=UTC)
    assert clockcheck.parse_local("00:05", "UTC", now) == dt.datetime(2026, 12, 3, 0, 5, tzinfo=UTC)
    now = dt.datetime(2026, 12, 3, 0, 5, tzinfo=UTC)
    assert clockcheck.parse_local("23:55", "UTC", now) == dt.datetime(
        2026, 12, 2, 23, 55, tzinfo=UTC
    )


def test_whole_hours_and_words() -> None:
    assert clockcheck.whole_hours(18_050) == 5.0
    assert clockcheck.whole_hours(-3_600) == -1.0
    assert clockcheck.whole_hours(1_800) == 0.5
    assert clockcheck.whole_hours(600) is None and clockcheck.whole_hours(30) is None
    assert clockcheck.offset_words(-180) == "3 minutes ahead of the true time"
    assert clockcheck.offset_words(45) == "45 seconds behind the true time"


def test_the_zone_is_remembered_on_the_drive(airlock_env: Path) -> None:
    assert clockcheck.remembered_zone() == ""
    clockcheck.remember_zone("America/Chicago")
    assert clockcheck.remembered_zone() == "America/Chicago"
    clockcheck.zone_path().write_text('{"zone": "Mars/Base"}', encoding="utf-8")
    assert clockcheck.remembered_zone() == ""  # an unknown zone is asked again
    with pytest.raises(ValueError, match="not a time zone name"):
        clockcheck.zone("Eastern")
    assert "on Wed 2 Dec (EST)" in clockcheck.local_text(
        dt.datetime(2026, 12, 2, 14, 18, tzinfo=UTC), "America/New_York"
    )


@pytest.mark.parametrize(
    ("text", "seconds"),
    [("+5h", 18_000.0), ("-30m", -1_800.0), ("+18000s", 18_000.0), ("+5:00", 18_000.0),
     ("+ 1.5 hours", 5_400.0), ("-2 minutes", -120.0)],
)  # fmt: skip
def test_clock_corrections_need_a_sign_and_an_amount(text: str, seconds: float) -> None:
    assert case_mod.parse_offset(text) == seconds


@pytest.mark.parametrize("text", ["5h", "+0h", "", "+five hours", "+5d"])
def test_bad_clock_corrections_are_refused(text: str) -> None:
    with pytest.raises(case_mod.CaseError):
        case_mod.parse_offset(text)


def test_the_report_lists_each_correction() -> None:
    doc = {"followups": [
        {"kind": "open", "number": 1},
        {"kind": "clock_correction", "number": 2, "utc": "2026-12-02T15:00:00Z", "by": "analyst",
         "offset_seconds": 18000.0, "reason": "compared with a phone",
         "corrected": {"started_utc": "2026-12-01T19:59:23Z",
                       "finished_utc": "2026-12-02T06:46:36Z"}},
    ]}  # fmt: skip
    ((label, text),) = render._clock_corrections(doc)
    assert label.startswith("Clock correction 2 (2026-12-02T15:00:00Z, by analyst)")
    assert text.startswith("Add +5 hours to every time AIRLOCK recorded for this run")
    assert "not affected" in text and "compared with a phone" in text
    assert "Corrected start 2026-12-01T19:59:23Z" in text
