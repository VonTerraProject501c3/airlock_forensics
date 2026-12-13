"""Memory-only analysis (task 4I.18): the files a step reads never reach the output drive.

When the analyst chooses it (default no), a step that copies files out of the read-only target
(pictures, video, sound, documents, and the hash triage) mounts a tmpfs, which lives in memory,
over its pending folder for the length of the step. Files are exported there, hashed, screened
and described as usual, then deleted, cleared ones too: only the records are kept. Tools see the
folder as before, because it is inside the step's own folder.

The tmpfs is capped at ``budget_bytes()``. A file larger than ``per_file_bytes()`` does not go in
it: as chosen, it gets a temporary copy on the output drive that is deleted as soon as its
analysis is done (``spill = "temp"``), or it is left out with a row saying so (``"skip"``).
Carved finds already sit on the output drive (the carver writes them there); in a memory-only
run they are deleted once screened and described.
"""

from __future__ import annotations

import contextlib
import os
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path

from airlock_common import proc

GIB = 1024**3
MAX_BUDGET = 16 * GIB
MIN_BUDGET = 256 * 1024**2
SPILLS = ("temp", "skip")
SPILL_HELP = {
    "temp": "Give it a temporary copy on the output drive, deleted as soon as it is analysed",
    "skip": "Leave it out; a row says it was not analysed and why",
}


# Memory-backed folders mounted by this process now: resolved path -> size in bytes.
_RAM_FOLDERS: dict[str, int] = {}


def mem_available(meminfo: Path = Path("/proc/meminfo")) -> int:
    try:
        for line in meminfo.read_text(encoding="ascii").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def budget_bytes(available: int | None = None) -> int:
    """The memory a step may fill: a quarter of what is free, at most 16 GiB."""
    free = mem_available() if available is None else available
    return max(MIN_BUDGET, min(MAX_BUDGET, free // 4))


def per_file_bytes(budget: int) -> int:
    """The largest file that goes in memory: half the budget, so a batch always fits two."""
    return budget // 2


def _mount(path: Path, size: int) -> None:
    proc.run(
        ["mount", "-t", "tmpfs", "-o", f"size={size},mode=0755,nosuid,nodev,noexec", "tmpfs",
         str(path)],
        check=True,
    )  # fmt: skip


def _umount(path: Path) -> None:
    proc.run(["umount", "--lazy", str(path)], check=False)


@contextlib.contextmanager
def ram_folder(
    path: Path,
    size: int,
    *,
    mount: Callable[[Path, int], None] | None = None,
    umount: Callable[[Path], None] | None = None,
) -> Iterator[Path]:
    """``path`` backed by memory for the block; emptied and unmounted after, whatever happens."""
    mount = mount or _mount
    umount = umount or _umount
    path.mkdir(parents=True, exist_ok=True)
    mount(path, size)
    key = str(path.resolve())
    _RAM_FOLDERS[key] = int(size)
    try:
        yield path
    finally:
        _RAM_FOLDERS.pop(key, None)
        for child in list(path.iterdir()) if path.is_dir() else []:
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child, ignore_errors=True)
            else:
                with contextlib.suppress(OSError):
                    child.unlink()
        umount(path)
        with contextlib.suppress(OSError):
            os.rmdir(path)


def ram_bytes(path: Path) -> int:
    """The size of the memory-backed folder that holds ``path`` (0 when it is on a drive).

    Task 4M.3: a copy written there is charged to the memory group of the tool that writes
    it, so that tool's group limit must leave room for it (``sandbox.ToolLimits.ram_bytes``).
    """
    here = path.resolve()
    for folder, size in _RAM_FOLDERS.items():
        root = Path(folder)
        if here == root or root in here.parents:
            return size
    return 0


def batches_by_bytes(sizes: list[int], budget: int, max_count: int) -> list[list[int]]:
    """Indexes of ``sizes`` grouped so no group holds more than ``budget`` bytes or
    ``max_count`` files, in order. Every size must already be at most ``per_file_bytes``."""
    out: list[list[int]] = []
    cur: list[int] = []
    used = 0
    for i, n in enumerate(sizes):
        if cur and (used + n > budget or len(cur) >= max_count):
            out.append(cur)
            cur, used = [], 0
        cur.append(i)
        used += n
    if cur:
        out.append(cur)
    return out
