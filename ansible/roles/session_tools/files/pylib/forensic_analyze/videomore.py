"""Screen the sampled videos of a finished run in full, from the menu (task 4N.11).

A run's video step is quick unless the run was asked for the full one: it scores about 20 key
frames of each video, and a video with none flagged is reported as sampled, never as cleared.
The whole-video screening, the transcript and the description are made on request:
``forensic-analyze --video-more RUN_DIR`` with ``--video-count`` or ``--video-folder``. The
analyst types no commands: the menu entry "AIRLOCK screen videos in full" runs
``forensic-analyze --video-more`` with no folder, and this asks instead: which run, and which
videos (some, a typed number, one folder, or all), each with a rough time. Nothing is changed
before the analyst confirms.

The folder is text about the evidence: it is compared with the paths in the run's file list
and goes nowhere else.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from airlock_common import jsonio, ui
from forensic_analyze import media

TITLE = "Screen videos in full"
STEP = media.MORE_STEP
FIRST = 25  # how many videos the first choice offers


def waiting(doc: dict[str, Any]) -> int:
    """Sampled videos of a run not yet screened in full, as its ``run.json`` records it: what
    the last video follow-up left, else what the video step sampled."""
    mods = {m.get("name"): m for m in doc.get("modules") or [] if isinstance(m, dict)}
    more = mods.get(STEP) or {}
    if "videos_left" in (more.get("details") or {}):
        return int(more["details"]["videos_left"] or 0)
    step = mods.get("video") or {}
    if step.get("status") != "ok":
        return 0
    return int((step.get("counts") or {}).get("sampled") or 0)


def runs(output_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    """Finished runs with sampled videos waiting, newest first."""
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


def _time(items: list[media.MediaItem]) -> str:
    from forensic_analyze import estimate  # noqa: PLC0415 - only for the menu

    size = sum(int(i.entry.get("size_bytes") or 0) for i in items)
    return estimate.duration(
        estimate.full_video_minutes(len(items), size, estimate.session_device())
    )


def _pick_run(found: list[tuple[Path, dict[str, Any]]]) -> tuple[Path, dict[str, Any]] | None:
    if len(found) == 1:
        return found[0]
    choices = [
        (str(n), f"{d.name} of case {d.parent.name}: {waiting(doc):,} videos waiting")
        for n, (d, doc) in enumerate(found, 1)
    ]
    picked = ui.ask_choice(TITLE, "Which run?", [*choices, ("stop", "Do nothing")], default="1")
    return None if picked == "stop" else found[int(picked) - 1]


def _typed_number(most: int) -> int | None:
    answer = ui.ask_text(TITLE, f"How many videos to screen in full (1 to {most:,})?")
    try:
        count = int(answer.replace(",", "").strip())
    except ValueError:
        count = 0
    if count < 1:
        ui.info(TITLE, "That is not a number of videos. Nothing was screened.")
        return None
    return min(count, most)


def _folder() -> str | None:
    folder = ui.ask_text(
        TITLE,
        "The folder on the drive, as the results page shows it (for example "
        "Users/name/Videos). Every waiting video in it and below it is screened in full:",
    ).strip()
    if not folder.strip("/"):
        ui.info(TITLE, "No folder was typed. Nothing was screened.")
        return None
    return folder


def _scope(
    scope: str, left: list[media.MediaItem], run_dir: Path
) -> tuple[int | None, str, list[media.MediaItem]] | None:
    """The answer as (count, folder, the videos it covers); None when nothing is to be done."""
    from forensic_analyze.modules import video  # noqa: PLC0415 - reads the run's rows

    if scope == "more":
        return FIRST, "", media.first_in_order(left, FIRST)
    if scope == "number":
        typed = _typed_number(len(left))
        return None if typed is None else (typed, "", media.first_in_order(left, typed))
    if scope == "folder":
        folder = _folder()
        if folder is None:
            return None
        inside = video.sampled_left(run_dir, folder)
        if not inside:
            ui.info(TITLE, "No sampled video in that folder is waiting.")
            return None
        return None, folder, inside
    return (None, "", left) if scope == "all" else None


def choose(output_root: Path) -> tuple[Path, int | None, str] | None:
    """The run, how many videos (None: every one in scope) and the folder ("" for the whole
    drive); None when there is nothing to do or the analyst says no."""
    from forensic_analyze.modules import video  # noqa: PLC0415 - reads the run's rows

    found = runs(output_root)
    if not found:
        ui.info(TITLE, "No finished run on this drive has sampled videos waiting.")
        return None
    picked = _pick_run(found)
    if picked is None:
        return None
    run_dir, _doc = picked
    left = video.sampled_left(run_dir)
    if not left:
        ui.info(TITLE, "No sampled video of that run is waiting.")
        return None
    first = media.first_in_order(left, FIRST)
    choices = [("more", f"{len(first):,} of them ({_time(first)})")] if len(left) > FIRST else []
    scope = ui.ask_choice(
        TITLE,
        f"Run {run_dir.name}: {len(left):,} videos were sampled, not screened over their whole "
        "length. Screen in full, with a transcript and a description of each cleared one:",
        [
            *choices,
            ("number", "A number of videos that I type"),
            ("folder", "Every waiting video in one folder of the drive"),
            ("all", f"All {len(left):,} ({_time(left)})"),
            ("stop", "Do nothing"),
        ],
        default="more" if choices else "all",
    )
    asked = _scope(scope, left, run_dir)
    if asked is None:
        return None
    count, folder, items = asked
    if not ui.ask_yes_no(
        TITLE,
        f"Screen {len(items):,} videos in full ({_time(items)})? The drive this run was made "
        "from must be attached, as it was for the run. Each video is read again and screened "
        "over its whole length; a cleared one is transcribed and described; no copy is kept. "
        "The rows are added after the run's other findings and the run is signed again.",
        default=True,
    ):
        return None
    return run_dir, count, folder
