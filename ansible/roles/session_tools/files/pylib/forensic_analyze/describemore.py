"""Describe more pictures of a finished run from the menu (task 4M.7).

A run's picture step screens every picture, but on a large drive it describes only the flagged
ones that may be described and a sample of the cleared ones (the first full content run spent
8.7 seconds on each description, which is weeks for a drive full of pictures). The rest are
described on request: ``forensic-analyze --describe-more RUN_DIR`` with ``--describe-count`` or
``--describe-folder``. The analyst types no commands: the menu entry "AIRLOCK describe more
pictures" runs ``forensic-analyze --describe-more`` with no folder, and this asks instead: which
run, and how many pictures (about as many again, a typed number, one folder, or all), each
with a rough time. Nothing is changed before the analyst confirms.

The folder is text about the evidence: it is compared with the paths in the run's file list
and goes nowhere else.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from airlock_common import jsonio, ui

TITLE = "Describe more pictures"
STEP = "describe_more"


def waiting(doc: dict[str, Any]) -> int:
    """Cleared pictures of a run with no description yet, as its ``run.json`` records it: what
    the last describe-more follow-up left, else what the picture step left for later."""
    mods = {m.get("name"): m for m in doc.get("modules") or [] if isinstance(m, dict)}
    more = mods.get(STEP) or {}
    if "left" in (more.get("details") or {}):
        return int(more["details"]["left"] or 0)
    step = mods.get("images") or {}
    if step.get("status") != "ok":
        return 0
    return int((step.get("counts") or {}).get("describe_on_request") or 0)


def runs(output_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    """Finished runs with cleared pictures waiting for a description, newest first."""
    out = []
    for path in (output_root / "cases").glob("*/*/run.json"):
        try:
            doc = jsonio.load_json(path)
        except (OSError, ValueError):
            continue
        if isinstance(doc, dict) and doc.get("status") == "complete" and waiting(doc) > 0:
            out.append((path.parent, doc))
    out.sort(key=lambda r: str((r[1].get("clock") or {}).get("started_utc") or ""), reverse=True)
    return out


def _time(pictures: int) -> str:
    from forensic_analyze import estimate  # noqa: PLC0415 - only for the menu

    return estimate.duration(estimate.describe_minutes(pictures, estimate.session_device()))


def _pick_run(found: list[tuple[Path, dict[str, Any]]]) -> tuple[Path, dict[str, Any]] | None:
    if len(found) == 1:
        return found[0]
    choices = [
        (str(n), f"{d.name} of case {d.parent.name}: {waiting(doc):,} pictures waiting")
        for n, (d, doc) in enumerate(found, 1)
    ]
    picked = ui.ask_choice(TITLE, "Which run?", [*choices, ("stop", "Do nothing")], default="1")
    return None if picked == "stop" else found[int(picked) - 1]


def _typed_number(most: int) -> int | None:
    answer = ui.ask_text(TITLE, f"How many more pictures to describe (1 to {most:,})?")
    try:
        count = int(answer.replace(",", "").strip())
    except ValueError:
        count = 0
    if count < 1:
        ui.info(TITLE, "That is not a number of pictures. Nothing was described.")
        return None
    return min(count, most)


def _folder(run_dir: Path) -> tuple[str, int] | None:
    from forensic_analyze.modules import images  # noqa: PLC0415 - reads the run's rows

    folder = ui.ask_text(
        TITLE,
        "The folder on the drive, as the results page shows it (for example "
        "Users/name/Pictures). Every waiting picture in it and below it is described:",
    ).strip()
    if not folder.strip("/"):
        ui.info(TITLE, "No folder was typed. Nothing was described.")
        return None
    inside = len(images.undescribed(run_dir, folder))
    if not inside:
        ui.info(TITLE, "No cleared picture in that folder is waiting for a description.")
        return None
    return folder, inside


def _scope(scope: str, run_dir: Path, left: int, step: int) -> tuple[int | None, str, int] | None:
    """The answer as (count, folder, pictures it covers); None when nothing is to be done."""
    if scope == "more":
        return step, "", step
    if scope == "number":
        typed = _typed_number(left)
        return None if typed is None else (typed, "", typed)
    if scope == "folder":
        got = _folder(run_dir)
        return None if got is None else (None, got[0], got[1])
    return (None, "", left) if scope == "all" else None


def choose(output_root: Path) -> tuple[Path, int | None, str] | None:
    """The run, how many pictures (None: every one in scope) and the folder ("" for the whole
    drive); None when there is nothing to do or the analyst says no."""
    from airlock_ai import config as aicfg  # noqa: PLC0415 - only for the menu

    found = runs(output_root)
    if not found:
        ui.info(
            TITLE,
            "No finished run on this drive has cleared pictures waiting for a description.",
        )
        return None
    picked = _pick_run(found)
    if picked is None:
        return None
    run_dir, doc = picked
    left = waiting(doc)
    step = min(left, max(1, aicfg.sample_pictures()))
    scope = ui.ask_choice(
        TITLE,
        f"Run {run_dir.name}: {left:,} cleared pictures have no description yet. Each was "
        "screened. Describe:",
        [
            ("more", f"About {step:,} more, in the order the run picked them ({_time(step)})"),
            ("number", "A number of pictures that I type"),
            ("folder", "Every waiting picture in one folder of the drive"),
            ("all", f"All {left:,} ({_time(left)})"),
            ("stop", "Do nothing"),
        ],
        default="more",
    )
    asked = _scope(scope, run_dir, left, step)
    if asked is None:
        return None
    count, folder, pictures = asked
    if not ui.ask_yes_no(
        TITLE,
        f"Describe {pictures:,} pictures ({_time(pictures)})? The drive this run was made from "
        "must be attached, as it was for the run. Each picture is read again, described and "
        "its copy deleted; the descriptions are added after the run's other findings and the "
        "run is signed again.",
        default=True,
    ):
        return None
    return run_dir, count, folder
