"""Time and space before and during a run (task 4I.11), per step and in total.

The record steps (file list, Recycle Bin, deletion history, accounts) read the file table, so
they are estimated from the drive's size. The content steps (hash triage, pictures, video, sound,
documents, timeline) depend on how many files of each kind there are and how large they are, so
they are estimated from file counts:

* before the run, from the file list of an earlier run of the same drive (same serial number
  and size) under the same output folder, when there is one; otherwise they say "after the file
  list";
* during the run, again as soon as the file list (the inventory step) is done, from this run's
  own list; the runner prints the result and records it in ``run.json``.

The closing whole-drive hash is its own line (a drive read directly is hashed once, after the
analysis). The rates below are planning numbers, measured roughly on the reference hardware
(USB 3 SSD at about 150 MB/s; on 2026-11-25 a 5 TB disk with a few million file-table entries
took 11 minutes for the file list), not promises.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from airlock_ai.audio import AUDIO_EXTENSIONS
from airlock_ai.documents import DOCUMENT_EXTENSIONS
from airlock_ai.screen import IMAGE_EXTENSIONS
from airlock_ai.video import VIDEO_EXTENSIONS
from airlock_common import jsonio
from forensic_analyze.inventory_index import index_path, iter_files

MB = 1_000_000
GB = 1_000_000_000
TB = 1_000_000_000_000
READ_MB_S = 150.0  # whole-drive reads (the hash)
FILE_READ_MB_S = 60.0  # reading many files one by one (hash triage, copies)
RECORD_MIN_PER_TB = {"inventory": 2.5, "recycle_bin": 1.0, "deletion_history": 1.0, "users": 1.5}
FAMILIES = {
    "images": IMAGE_EXTENSIONS,
    "video": VIDEO_EXTENSIONS,
    "audio": AUDIO_EXTENSIONS,
    "documents": DOCUMENT_EXTENSIONS,
}
# Seconds per file for the model work of each content step, by where the AI runs.
SECONDS_PER_FILE = {
    # A picture that is copied, read by exiftool and screened, with no description. In the
    # first full content run (2026-12-04) this took 0.32 s a picture.
    "images": {"gpu": 0.4, "cpu": 1.5, "off": 1.0},
    "documents": {"gpu": 15.0, "cpu": 90.0, "off": 2.0},  # text, then a summary
    "audio": {"gpu": 20.0, "cpu": 60.0, "off": 1.0},
    "video": {"gpu": 30.0, "cpu": 120.0, "off": 10.0},
}
# Task 4M.7: seconds for one picture's description, on top of the above. In that run a
# description took 8.7 s with 4,096 tokens a picture; with 1,024 the planning number is 4 s.
DESCRIBE_SECONDS = {"gpu": 4.0, "cpu": 44.0, "off": 0.0}
# Task 4N.11: seconds for one video's quick screening (about 20 key frames read and scored).
# Planning numbers, not yet measured on a run.
QUICK_VIDEO_SECONDS = {"gpu": 4.0, "cpu": 20.0, "off": 2.0}
# Seconds per MB of content, for the media read and transcribed (video and sound).
SECONDS_PER_MB = {"video": 0.4, "audio": 2.0}
TIMELINE_FILES_PER_MIN = 8000.0
RECORD_BYTES_PER_ENTRY = 3500  # file list and records: about 3.5 GB a million entries
STEP_ORDER = ("inventory", "recycle_bin", "deletion_history", "users", "malware", "images",
              "video", "audio", "documents", "timeline")  # fmt: skip


@dataclass
class Counts:
    """What a file list holds: entries, and per kind of content, how many files and bytes."""

    entries: int
    files: int
    total_bytes: int
    families: dict[str, tuple[int, int]]  # kind -> (files, bytes)
    source: str  # "this run", or the earlier run it came from


@dataclass
class Line:
    step: str
    minutes: float | None  # None: not known yet
    write_bytes: int
    basis: str


def _family(name: str) -> str:
    dot = name.rfind(".")
    ext = name[dot:].lower() if dot > 0 else ""
    return next((k for k, exts in FAMILIES.items() if ext and ext in exts), "")


def counts_from_index(run_dir: Path, source: str = "this run") -> Counts | None:
    if not index_path(run_dir).is_file():
        return None
    fam: dict[str, list[int]] = {k: [0, 0] for k in FAMILIES}
    entries = files = total = 0
    for e in iter_files(run_dir):
        entries += 1
        size = int(e.get("size_bytes") or 0)
        if size <= 0:
            continue
        files += 1
        total += size
        k = _family(str(e.get("path", "")).rsplit("/", 1)[-1])
        if k:
            fam[k][0] += 1
            fam[k][1] += size
    return Counts(entries, files, total, {k: (v[0], v[1]) for k, v in fam.items()}, source)


def earlier_counts(output_root: Path, serial: str, size_bytes: int) -> Counts | None:
    """Counts from the newest earlier run of the same drive (serial and size) with a file list."""
    if not serial:
        return None
    found: list[tuple[float, Path]] = []
    for doc_path in (output_root / "cases").glob("*/*/run.json"):
        try:
            doc = jsonio.load_json(doc_path)
        except (OSError, ValueError):
            continue
        tgt = doc.get("target") if isinstance(doc, dict) else None
        if not isinstance(tgt, dict) or tgt.get("serial") != serial:
            continue
        if (
            int(tgt.get("size_bytes") or 0) != size_bytes
            or not index_path(doc_path.parent).is_file()
        ):
            continue
        found.append((doc_path.stat().st_mtime, doc_path.parent))
    if not found:
        return None
    run = max(found)[1]
    return counts_from_index(run, source=f"the file list of run {run.name}")


def ai_device(effective: dict[str, Any] | None, choice: dict[str, Any] | None = None) -> str:
    """``gpu``, ``cpu`` or ``off``: where the model runs.

    ``effective`` is what the model server reported when it started (``effective.json``). The
    server starts only at the first description, so before a run there is usually no such
    file; ``choice`` is then the tier ``ai-probe`` chose at boot (task 4M.5: the estimate said
    "AI on cpu" on a machine whose GPU was then used).
    """
    if not effective:
        try:
            layers = int((choice or {}).get("n_gpu_layers") or 0)
        except (TypeError, ValueError):
            layers = 0
        return "gpu" if layers > 0 else "cpu"
    if effective.get("fallback") == "off":
        return "off"
    place = effective.get("placement") or {}
    buffers = place.get("model_buffers_mib") or {}
    on_gpu = any("CPU" not in k and float(v or 0) > 0 for k, v in buffers.items())
    return "gpu" if on_gpu else "cpu"


def load_effective() -> dict[str, Any] | None:
    try:
        from airlock_ai import llm  # noqa: PLC0415 - optional

        doc = jsonio.load_json(llm.run_dir() / "effective.json")
    except (ImportError, OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def load_choice() -> dict[str, Any] | None:
    try:
        from airlock_ai import probe  # noqa: PLC0415 - optional

        doc = probe.load_choice()
    except (ImportError, OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def session_device() -> str:
    """Where the model runs in this session: as the server reported, else as chosen at boot."""
    return ai_device(load_effective(), load_choice())


def describe_sample(setting: str) -> int | None:
    """Task 4M.7: how many cleared pictures a run describes at most: the sample size from the
    AI configuration, or None when the run describes every one (``describe_pictures: all``)."""
    if setting == "all":
        return None
    from airlock_ai import config as aicfg  # noqa: PLC0415

    return aicfg.sample_pictures()


def describe_minutes(pictures: int, device: str) -> float:
    """Minutes to describe ``pictures`` more pictures in a follow-up (copied out, hashed,
    described; the screening result is reused)."""
    return pictures * (DESCRIBE_SECONDS[device] + 0.2) / 60


def full_video_minutes(videos: int, size_bytes: int, device: str) -> float:
    """Minutes to screen ``videos`` videos over their whole length, with a transcript and a
    description of each (a full video step, or the follow-up to a quick one)."""
    secs = videos * SECONDS_PER_FILE["video"][device] + size_bytes / MB * SECONDS_PER_MB["video"]
    return (secs + size_bytes / MB / FILE_READ_MB_S) / 60


def _content_line(
    step: str, c: Counts, device: str, sample: int | None = None, video_quick: bool = False
) -> Line:
    if step == "malware":
        minutes = c.total_bytes / MB / FILE_READ_MB_S / 60
        return Line(step, minutes, 0, f"reads {c.files:,} files, {human(c.total_bytes)}")
    if step == "timeline":
        return Line(step, c.entries / TIMELINE_FILES_PER_MIN, c.entries * 300,
                    f"{c.entries:,} file-table entries")  # fmt: skip
    n, size = c.families.get(step, (0, 0))
    if step == "video" and video_quick:
        secs = n * QUICK_VIDEO_SECONDS[device] + size / MB / FILE_READ_MB_S
        return Line(
            step,
            secs / 60,
            0,
            f"{n:,} videos, {human(size)} read; a sample of each is screened, and the whole-"
            f"video screening, transcripts and descriptions are made on request (about "
            f"{duration(full_video_minutes(n, size, device))} for all of them); AI on {device}",
        )
    secs = n * SECONDS_PER_FILE[step][device] + size / MB * SECONDS_PER_MB.get(step, 0)
    secs += size / MB / FILE_READ_MB_S
    what = {"images": "pictures", "video": "videos", "audio": "sound files",
            "documents": "documents"}[step]  # fmt: skip
    basis = f"{n:,} {what}, {human(size)} copied; AI on {device}"
    if step == "images":
        described = n if sample is None else min(n, sample)
        secs += described * DESCRIBE_SECONDS[device]
        if described < n:
            basis = (
                f"{n:,} {what}, {human(size)} copied; all screened, about {described:,} "
                f"described now and the rest on request; AI on {device}"
            )
    return Line(step, secs / 60, size, basis)


def plan(
    steps: list[str],
    size_bytes: int,
    counts: Counts | None,
    device: str,
    *,
    hash_passes: int = 1,
    sample: int | None = None,
    video_quick: bool = False,
) -> list[Line]:
    """One line per planned step, then the closing hash. ``sample``: how many pictures the
    picture step describes at most (None: every one; task 4M.7). ``video_quick``: the video
    step samples each video (task 4N.11)."""
    out: list[Line] = []
    for step in [s for s in STEP_ORDER if s in steps]:
        if step in RECORD_MIN_PER_TB:
            minutes = RECORD_MIN_PER_TB[step] * size_bytes / TB
            write = RECORD_BYTES_PER_ENTRY * counts.entries if counts and step == "inventory" else 0
            out.append(Line(step, max(minutes, 1.0), write, "reads the file table"))
        elif counts is None:
            out.append(Line(step, None, 0, "estimated after the file list"))
        else:
            out.append(_content_line(step, counts, device, sample, video_quick))
    hash_min = hash_passes * size_bytes / MB / READ_MB_S / 60
    out.append(Line("closing hash", hash_min, 0, f"reads the whole drive {hash_passes} time(s)"))
    return out


def human(n: float) -> str:
    for unit, size in (("TB", TB), ("GB", GB), ("MB", MB)):
        if n >= size:
            return f"{n / size:.1f} {unit}"
    return f"{int(n)} bytes"


def duration(minutes: float | None) -> str:
    if minutes is None:
        return "after the file list"
    if minutes < 2:
        return "about a minute"
    if minutes < 90:
        return f"about {round(minutes)} min"
    hours = minutes / 60
    return f"about {hours:.0f} h" if hours < 48 else f"about {hours / 24:.1f} days"


def render(lines: list[Line], titles: dict[str, str], counts: Counts | None) -> str:
    """The estimate as text: a line per step, the total, and what it is based on."""
    rows = [
        f"  {titles.get(ln.step, ln.step.capitalize()):<26} {duration(ln.minutes):<20} "
        f"{('writes ' + human(ln.write_bytes)) if ln.write_bytes else '':<18} {ln.basis}"
        for ln in lines
    ]
    known = [ln.minutes for ln in lines if ln.minutes is not None]
    unknown = [ln for ln in lines if ln.minutes is None]
    total = f"Total: {duration(sum(known))}"
    if unknown:
        total += f", plus {len(unknown)} step(s) estimated after the file list"
    total += f"; writes about {human(sum(ln.write_bytes for ln in lines))} to the output drive."
    basis = (
        f"Content steps are estimated from {counts.source} ({counts.files:,} files)."
        if counts
        else "Content steps are estimated once the file list is done (it is the first step)."
    )
    return "\n".join([*rows, total, basis, "Rough planning numbers, not promises."])


def as_record(lines: list[Line], counts: Counts | None, device: str) -> dict[str, Any]:
    """The estimate for ``run.json``."""
    return {
        "device": device,
        "counts": None
        if counts is None
        else {
            "entries": counts.entries,
            "files": counts.files,
            "total_bytes": counts.total_bytes,
            "families": {k: list(v) for k, v in counts.families.items()},
            "source": counts.source,
        },
        "steps": [
            {
                "step": ln.step,
                "minutes": None if ln.minutes is None else round(ln.minutes, 1),
                "write_bytes": ln.write_bytes,
                "basis": ln.basis,
            }
            for ln in lines
        ],
        "env": {"read_mb_s": READ_MB_S, "cpus": os.cpu_count()},
    }
