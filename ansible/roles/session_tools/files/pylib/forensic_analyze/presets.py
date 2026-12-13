"""Presets (task 4C.4), the carving choice (task 4H.4) and rough time and space estimates.

Quick, Standard, and Full are fixed module lists (docs/dev/contract.md section 8a). Custom is a
checklist of the modules that exist on this build. Carving is in no preset and no checklist: it
runs only when the run's carve level says so (``--carve-level``, or its own wizard step, whose
default is no). The estimates are rough planning numbers for the output picker and the docs,
not promises.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

QUICK: tuple[str, ...] = ("inventory", "recycle_bin", "deletion_history", "malware")
STANDARD: tuple[str, ...] = (*QUICK, "users", "images", "video", "audio", "documents", "timeline")
# Full runs Standard's modules; it differs in what they do (the deletion history also searches
# unallocated space for old journal records). It no longer brings carving with it.
FULL: tuple[str, ...] = STANDARD
CARVE = "carve"
# "no", or a level of carving (tasks 4H.4, 4H.6), from the least kept to the most.
CARVE_LEVELS: tuple[str, ...] = ("no", "index", "chosen", "all")
CARVE_HELP: dict[str, str] = {
    "no": "Do not carve",
    "index": "List what is found (type, place, size, SHA-256) and keep none of the files",
    "chosen": "List what is found and keep only the kinds of file you pick",
    "all": "Carve unused space and keep every file found that passes screening",
}
# What level "chosen" may be asked to keep: the carver's file families.
CARVE_FAMILIES: tuple[str, ...] = ("images", "video", "audio", "documents")

PRESETS: dict[str, tuple[str, ...]] = {"quick": QUICK, "standard": STANDARD, "full": FULL}
# Task 4K.4: steps that read the file list the inventory step writes (inventory_index); in a
# run without inventory they read an earlier run's list of the same drive, or inventory runs.
FILE_LIST = "inventory"
NEEDS_FILE_LIST = frozenset(
    {"recycle_bin", "malware", "users", "images", "video", "audio", "documents", CARVE}
)
PRESET_NAMES: tuple[str, ...] = ("quick", "standard", "full", "custom")

# Task 4I.10: one line per step in the wizard's checklist: what it finds, what it writes, and how
# fast it is. The speed is a class, not a number: on the 2026-11-29 review drive (5 TB) the record
# steps took minutes while the per-size table above said hours; 4I.11 estimates from the files.
STEP_LINES: dict[str, tuple[str, str, str]] = {
    "inventory": ("every file, live and deleted", "small", "minutes"),
    "recycle_bin": ("what went to the Recycle Bin", "small", "minutes"),
    "deletion_history": ("NTFS journal deletions", "copies it", "minutes"),
    "users": ("accounts, owners, USB drives, activity", "small", "minutes"),
    "malware": ("hash lists and malware", "reads every file", "slow"),
    "images": ("screening, descriptions", "copies pictures", "slow"),
    "video": ("screening, transcripts", "copies videos", "slowest"),
    "audio": ("transcripts, summaries", "copies sound", "slow"),
    "documents": ("text, authors, summaries", "copies documents", "slow"),
    "timeline": ("every time stamp in one list", "writes a timeline", "slow"),
}
QUICK_SELECTIONS: tuple[str, ...] = ("quick", "standard", "full", "none")
QUICK_HELP: dict[str, str] = {
    "quick": "Quick: file list, Recycle Bin, deletion history, hash triage",
    "standard": "Standard: Quick plus accounts, pictures, video, sound, documents, timeline",
    "full": "Full: Standard, and old deletion records from unused space (slow)",
    "none": "Nothing ticked: pick every step yourself",
}


def step_line(name: str) -> str:
    """``finds (writes, speed)`` for the checklist; the step's name is shown beside it."""
    finds, writes, speed = STEP_LINES.get(name, ("", "", ""))
    detail = ", ".join(x for x in (writes, speed) if x)
    return f"{finds} ({detail})" if finds else name


def preset_of(selected: Sequence[str], start: str) -> str:
    """The preset a ticked list is (``start`` first, as Full and Standard tick the same
    steps), else ``custom``."""
    chosen = set(selected)
    for name in (start, "quick", "standard"):
        if name in PRESETS and chosen == set(PRESETS[name]):
            return name
    return "custom"


PRESET_HELP: dict[str, str] = {
    "quick": "File list, recycle bin, deletion history, hash triage",
    "standard": "Quick plus users, images, video, audio, documents, timeline",
    "full": "Standard plus old deletion records from unused space (slow)",
    "custom": "Pick the categories yourself",
}

GIB = 1024**3

# Rough minutes per 100 GiB of target for each module on a USB 3 SSD at about 150 MB/s. The
# NTFS record modules read the file table, not the whole drive: on a 5 TB laptop disk with
# a few million file-table entries the inventory took 11 min, recycle bin 4 and deletion history
# under 1 (2026-11-25).
MINUTES_PER_100GIB: dict[str, float] = {
    "inventory": 1,
    "recycle_bin": 0.5,
    "deletion_history": 0.5,
    "users": 5,
    "malware": 30,
    "images": 30,
    "video": 60,
    "audio": 60,
    "documents": 20,
    "timeline": 120,
    "carve": 180,
}

# Rough share of the target size each module may write to the output drive. The file list grows
# with the number of files: on that 5 TB disk the copied file table (2.3 GB) and several million
# records filled an 8 GiB OUTPUT before the exports were written, so about 3 GiB per TiB of
# drive. The record modules have caps below.
OUTPUT_SHARE: dict[str, float] = {
    "inventory": 0.003,
    "recycle_bin": 0.0005,
    "deletion_history": 0.005,
    "users": 0.001,
    "malware": 0.001,
    "images": 0.05,
    "video": 0.10,
    "audio": 0.03,
    "documents": 0.03,
    "timeline": 0.02,
}

# Modules whose output is a bounded set of records (the NTFS change journal, recycle bin entries,
# user profiles, malware matches), not something that grows with the drive. On a 5 TB laptop
# disk the uncapped shares asked for 42 GiB for a quick, read-only run (2026-11-24).
OUTPUT_CAP_BYTES: dict[str, int] = {
    "recycle_bin": 256 * 1024**2,
    "deletion_history": 4 * 1024**3,  # the copied change journal was 2.6 GB there
    "users": 256 * 1024**2,
    "malware": 256 * 1024**2,
}

HASH_MB_PER_S = 150.0
BASE_OUTPUT_BYTES = 64 * 1024**2
# Carving reads the target itself and keeps what it finds: a rough fifth of the space searched,
# and a spare. Only where the carver cannot read the target (an E01 image) is the unallocated
# space copied to the output drive first, and that copy needs room as well (task 4H.5).
CARVE_FOUND_SHARE = 0.20
CARVE_SPARE_BYTES = 1 * GIB
# Levels "index" and "chosen" (task 4H.6): each find is hashed and deleted while the carver
# runs. The carver may write at most CARVE_INDEX_FILE_CAP per find, and is stopped if what
# waits to be hashed ever passes CARVE_INDEX_SCRATCH_BYTES. Both are fixed, whatever the drive.
CARVE_INDEX_FILE_CAP = 1 * GIB
CARVE_INDEX_SCRATCH_BYTES = 4 * GIB
# bulk_extractor finds (task 4H.8): each kind of feature gives at most this many rows per
# volume, the first by offset; the count beyond it is stated and the feature file kept. A value
# longer than BULK_VALUE_CHARS is cut in its row (the feature file has it whole).
BULK_FEATURE_CAP = 1000
BULK_VALUE_CHARS = 512


class PresetError(ValueError):
    """An unknown preset or module name."""


def modules_for(
    preset: str,
    available: Sequence[str],
    custom: Iterable[str] | None = None,
    *,
    carve: bool = False,
) -> tuple[list[str], list[str]]:
    """Return (planned, missing): modules of ``preset`` in run order, and those not on this build.

    ``available`` is the registry's module names in run order. For ``custom``, ``custom`` lists
    the wanted names; unknown names raise ``PresetError``. The carve module is planned only
    when ``carve`` is true, whatever the preset; naming it in a custom list is refused.
    """
    if preset == "custom":
        wanted = [m.strip() for m in (custom or []) if m.strip()]
        if CARVE in wanted:
            raise PresetError(
                "carving is not picked in --modules: choose it with --carve-level "
                f"({', '.join(CARVE_LEVELS)})"
            )
        if not wanted:
            raise PresetError("custom preset needs --modules a,b,c")
        unknown = [m for m in wanted if m not in FULL and m not in available]
        if unknown:
            raise PresetError(f"unknown module(s): {', '.join(unknown)}")
    elif preset in PRESETS:
        wanted = list(PRESETS[preset])
    else:
        raise PresetError(f"unknown preset {preset!r}; use quick, standard, full, or custom")
    if carve:
        wanted.append(CARVE)
    planned = [m for m in available if m in wanted]
    missing = [m for m in wanted if m not in available]
    return planned, missing


@dataclass(frozen=True)
class Estimate:
    minutes: float
    output_bytes: int

    def describe(self) -> str:
        hours, mins = divmod(round(self.minutes), 60)
        span = f"{hours} h {mins} min" if hours else f"{mins} min"
        return f"about {span}, about {self.output_bytes / GIB:.1f} GiB of output"


def carve_estimate(level: str, unallocated_bytes: int, copied_bytes: int = 0) -> Estimate:
    """Rough time and output room for carving ``unallocated_bytes`` at ``level``.

    ``copied_bytes`` is the part of that space that has to be copied to the output drive first.
    """
    if level not in CARVE_LEVELS:
        raise PresetError(f"unknown carve level {level!r}; use {', '.join(CARVE_LEVELS)}")
    if level == "no":
        return Estimate(minutes=0.0, output_bytes=0)
    minutes = MINUTES_PER_100GIB[CARVE] * unallocated_bytes / (100 * GIB)
    room = copied_bytes + CARVE_SPARE_BYTES
    if level != "all":
        room += CARVE_INDEX_SCRATCH_BYTES
    if level != "index":
        room += int(CARVE_FOUND_SHARE * unallocated_bytes)
    return Estimate(minutes=minutes, output_bytes=room)


def estimate(
    modules: Iterable[str],
    target_bytes: int,
    *,
    image_mode: bool = False,
    hash_before: bool = False,
) -> Estimate:
    """Rough run time and output size for ``modules`` on a target of ``target_bytes``."""
    size_100g = target_bytes / (100 * GIB)
    # Carving is estimated from the unallocated space it will read (carve_estimate).
    mods = [m for m in modules if m != CARVE]
    minutes = sum(MINUTES_PER_100GIB.get(m, 10) for m in mods) * size_100g
    # A target read directly is hashed once (twice with hash_before); image mode hashes before
    # and after and adds a copy and a verify.
    passes = 4 if image_mode else 2 if hash_before else 1
    minutes += passes * (target_bytes / (HASH_MB_PER_S * 1e6)) / 60
    out = BASE_OUTPUT_BYTES + sum(
        min(int(OUTPUT_SHARE.get(m, 0.01) * target_bytes), OUTPUT_CAP_BYTES.get(m, target_bytes))
        for m in mods
    )
    if image_mode:
        out += target_bytes
    return Estimate(minutes=minutes, output_bytes=out)
