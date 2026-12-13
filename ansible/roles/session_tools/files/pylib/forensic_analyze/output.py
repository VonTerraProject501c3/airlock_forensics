"""Output picker (task 4C.3).

The default is the drive's own ``OUTPUT`` partition. Another drive can be used once it has been
made writable with ``evidence-unlock-output``. The picker checks that the folder is writable, is
not on the evidence drive, and has room for a rough estimate of the chosen modules and mode.

Task 4I.13: the space message names the place (the AIRLOCK drive's ``OUTPUT`` partition, or
another drive, with its device and size), says what is written there and why (records, and a
copy of each picture, video, sound file and document the content steps read, flagged ones
deleted at once), sized from an earlier run of the same drive when there is one, and what to do
when it does not fit.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from airlock_common import paths
from forensic_analyze import presets
from forensic_analyze.target import human_size


class OutputError(RuntimeError):
    """The output folder cannot be used. The message says why and what to do."""


@dataclass
class OutputCheck:
    root: str
    free_bytes: int
    needed_bytes: int
    estimate: str
    enough_space: bool
    hard_requirement: bool  # image mode: the copy must fit
    place: str = ""  # where the results go, in words (task 4I.13)
    total_bytes: int = 0
    copy_steps: tuple[str, ...] = ()  # planned steps that copy files out
    copies_bytes: int | None = None  # known from an earlier run's file list, else None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_root() -> Path:
    return paths.output_dir()


def _top_disk(sys_dir: Path) -> str:
    """Disk name for a /sys block folder; a partition's folder sits inside its disk's folder."""
    if not sys_dir.exists():
        return ""
    if (sys_dir / "partition").exists():
        return sys_dir.parent.name
    return sys_dir.name


def disk_of(path: Path) -> str:
    """The top-level block device name holding ``path`` (e.g. ``sdb``), or "" if unknown."""
    try:
        dev = os.stat(path).st_dev
        return _top_disk(Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}").resolve())
    except OSError:
        return ""


def disk_of_device(dev_path: str) -> str:
    """The top-level disk name of a device node (``/dev/sdb1`` gives ``sdb``)."""
    name = Path(os.path.realpath(dev_path)).name
    try:
        return _top_disk((Path("/sys/class/block") / name).resolve()) or name
    except OSError:
        return name


def check_writable(root: Path) -> None:
    if not root.is_dir():
        raise OutputError(
            f"Output folder {root} does not exist. Plug in the output drive and unlock it with "
            "evidence-unlock-output, or pass --output with an existing folder."
        )
    try:
        fd, name = tempfile.mkstemp(prefix=".airlock-write-test.", dir=root)
        os.close(fd)
        os.unlink(name)
    except OSError as exc:
        raise OutputError(
            f"Output folder {root} is not writable ({exc.strerror}). "
            "Unlock the drive with evidence-unlock-output, or pick another folder."
        ) from exc


def check_not_target(root: Path, target_path: str, target_kind: str) -> None:
    if target_kind != "device":
        return
    target_disk = disk_of_device(target_path)
    holder = disk_of(root)
    if holder and target_disk and holder == target_disk:
        raise OutputError(
            f"Output folder {root} is on the evidence drive {target_path}. "
            "Choose a folder on another drive."
        )


COPY_STEPS = ("images", "video", "audio", "documents")
COPY_ONE = {"images": "picture", "video": "video", "audio": "sound file",
            "documents": "document"}  # fmt: skip


def mount_source(root: Path) -> str:
    """The device holding ``root`` (from ``/proc/self/mounts``), or ""."""
    best, source = "", ""
    try:
        lines = Path("/proc/self/mounts").read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    real = str(root.resolve())
    for line in lines:
        parts = line.split()
        if len(parts) < 2:
            continue
        mnt = parts[1].replace("\\040", " ")
        if (real == mnt or real.startswith(mnt.rstrip("/") + "/")) and len(mnt) > len(best):
            best, source = mnt, parts[0]
    return source


def place_of(root: Path) -> str:
    try:
        ours = root.resolve() == default_root().resolve() or default_root().resolve() in (
            root.resolve().parents
        )
    except OSError:
        ours = False
    dev = mount_source(root)
    on = f" ({dev})" if dev.startswith("/dev/") else ""
    if ours:
        return f"the OUTPUT partition of the AIRLOCK drive{on}"
    return f"{root}{on}"


def check_space(
    root: Path,
    modules: list[str],
    target_bytes: int,
    *,
    image_mode: bool,
    hash_before: bool = False,
    counts: Any = None,
) -> OutputCheck:
    """``counts`` (``estimate.Counts`` of an earlier run of the drive) sizes the copies."""
    est = presets.estimate(modules, target_bytes, image_mode=image_mode, hash_before=hash_before)
    usage = shutil.disk_usage(root)
    copy_steps = tuple(m for m in COPY_STEPS if m in modules)
    needed = est.output_bytes
    copies = None
    if counts is not None:
        copies = sum(counts.families.get(m, (0, 0))[1] for m in copy_steps)
        others = [m for m in modules if m not in COPY_STEPS]
        rec = presets.estimate(others, target_bytes, image_mode=image_mode, hash_before=hash_before)
        needed = rec.output_bytes + copies
    return OutputCheck(
        root=str(root),
        free_bytes=usage.free,
        needed_bytes=needed,
        estimate=est.describe(),
        enough_space=usage.free >= needed,
        hard_requirement=image_mode,
        place=place_of(root),
        total_bytes=usage.total,
        copy_steps=copy_steps,
        copies_bytes=copies,
    )


def space_message(chk: OutputCheck) -> str:
    """Where results go, what is written there and why, and what to do when it does not fit."""
    where = chk.place or chk.root
    head = (
        f"Results go to {where}: {human_size(chk.total_bytes)} in all, "
        f"{human_size(chk.free_bytes)} free."
    )
    if chk.hard_requirement:
        return (
            f"{head} Copy first needs about {human_size(chk.needed_bytes)}, most of it the copy "
            "of the whole drive. If it does not fit, use a larger output drive "
            "(evidence-unlock-output) or read the drive directly."
        )
    what = "The run writes the file list and records there"
    if chk.copy_steps:
        one = [COPY_ONE[m] for m in chk.copy_steps]
        kinds = one[0] if len(one) == 1 else ", ".join(one[:-1]) + " and " + one[-1]
        sized = (
            f"about {human_size(chk.copies_bytes)}, from an earlier run of this drive"
            if chk.copies_bytes is not None
            else "not known until the file list is done"
        )
        what += (
            f", and a copy of each {kinds} it reads ({sized}), because screening and describing "
            "a file needs the file itself; flagged pictures and videos are deleted at once"
        )
    what += f". Rough total: up to about {human_size(chk.needed_bytes)}."
    advice = ""
    if not chk.enough_space:
        from forensic_analyze.modules import KNOWN_TITLES  # noqa: PLC0415

        steps = ", ".join(KNOWN_TITLES.get(m, m) for m in chk.copy_steps)
        advice = (
            " It may not fit. You can untick the steps that copy files"
            + (f" ({steps})" if steps else "")
            + ", go back and choose Memory only (no copies are kept), use a larger output drive "
            "(evidence-unlock-output), or go ahead: a run that fills the drive stops and can be "
            "resumed after you free space."
        )
    return f"{head} {what}{advice}"


def prepare(
    root: Path,
    *,
    target_path: str,
    target_kind: str,
    target_bytes: int,
    modules: list[str],
    image_mode: bool,
    hash_before: bool = False,
    counts: Any = None,
) -> OutputCheck:
    """All output checks. Raises ``OutputError`` for a hard failure; returns the space check."""
    check_writable(root)
    check_not_target(root, target_path, target_kind)
    chk = check_space(
        root,
        modules,
        target_bytes,
        image_mode=image_mode,
        hash_before=hash_before,
        counts=counts,
    )
    if image_mode and not chk.enough_space:
        raise OutputError(
            space_message(chk) + " Copy-first mode needs room for a full copy. "
            "Use a larger output drive or --mode direct."
        )
    return chk
