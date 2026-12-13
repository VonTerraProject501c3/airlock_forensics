"""What carving would read, measured before the run starts (task 4H.4).

Carving is chosen in its own wizard step, and the choice is made on numbers: how much unused
space there is to search, how long that takes and how much room it needs on the output drive.
This module measures the first of those with the rule the carve module itself uses: on NTFS
the volume's allocation map (``$Bitmap``, one bit per cluster) is read and the clear bits
counted; on every other file system the whole volume is assumed.

It also says how the carver will reach each volume (task 4H.5): ``in_place``, on the read-only
target itself, or ``copy``, where the carver cannot read the target and the volume's unused
space is copied to the output drive first.

Nothing here writes to the evidence: the tools run through the caller's sandbox on a target
that is already open read-only, and the map goes to a temporary folder that the caller removes.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from forensic_analyze import fsdetect
from forensic_analyze.api import Volume
from forensic_analyze.target import human_size

# File systems the carver is not run on.
SKIP_FS = frozenset({"unknown", "", "swap", "bitlocker"})
BITMAP_ADDRESS = "6"  # $Bitmap is always file-table entry 6
DEFAULT_CLUSTER = 4096
_CHUNK = 1 << 20


IN_PLACE = "in_place"
COPY = "copy"


def method(evidence: str | os.PathLike[str], vol: Volume) -> tuple[str, str]:
    """How the carver reaches ``vol``: (``in_place`` or ``copy``, why)."""
    if fsdetect.image_type(evidence) != "raw":
        return COPY, "the carver cannot read this image format"
    if os.geteuid() == 0 and shutil.which("losetup"):
        return IN_PLACE, "a read-only loop device over the volume"
    if vol.offset_bytes == 0:
        return IN_PLACE, "the target itself: the volume starts at its first byte"
    return COPY, "not root: no read-only device can be made for a volume at an offset"


@dataclass(frozen=True)
class VolumeSpace:
    """The space carving would read on one volume. ``basis`` is ``bitmap`` or ``volume``;
    ``method`` is ``in_place`` or ``copy``."""

    index: int
    fs_type: str
    unallocated_bytes: int
    basis: str
    method: str = IN_PLACE

    def describe(self) -> str:
        how = (
            "unused space, from the volume's allocation map"
            if self.basis == "bitmap"
            else "the whole volume (its unused space cannot be measured beforehand)"
        )
        where = "; copied to the output drive while it is searched" if self.method == COPY else ""
        return (
            f"Volume {self.index} ({self.fs_type}): {human_size(self.unallocated_bytes)}, "
            f"{how}{where}"
        )


def carvable(vol: Volume) -> bool:
    return vol.fs_type not in SKIP_FS and not vol.bitlocker


def free_clusters(path: str | os.PathLike[str], clusters: int | None = None) -> int:
    """Clear bits in an allocation map (bit N of the file is cluster N; 0 = free).

    ``clusters`` is the number of clusters in the volume: the map is padded to a whole number
    of bytes and more, and the padding is not free space.
    """
    free = 0
    seen = 0
    with open(path, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            bits = len(chunk) * 8
            value = int.from_bytes(chunk, "little")
            if clusters is not None and seen + bits > clusters:
                keep = max(clusters - seen, 0)
                free += keep - (value & ((1 << keep) - 1)).bit_count()
                break
            free += bits - value.bit_count()
            seen += bits
    return free


def cluster_size(fsstat_text: str) -> int:
    for line in fsstat_text.splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip() in {"Cluster Size", "Block Size"} and value.strip().isdigit():
            return int(value.strip()) or DEFAULT_CLUSTER
    return DEFAULT_CLUSTER


def _ntfs_free_bytes(
    evidence: str, vol: Volume, tool: fsdetect.ToolFn, workdir: Path
) -> int | None:
    where = ["-i", fsdetect.image_type(evidence), "-o", str(vol.offset_bytes // 512), evidence]
    stat = tool(["fsstat", *where])
    if stat.returncode != 0:
        return None
    size = cluster_size(stat.stdout or "")
    out = workdir / f"bitmap-v{vol.index}.bin"
    try:
        cp = tool(["icat", *where, BITMAP_ADDRESS], stdout_path=out)
        if cp.returncode != 0 or not out.is_file() or out.stat().st_size == 0:
            return None
        clusters = vol.size_bytes // size if vol.size_bytes else None
        return free_clusters(out, clusters) * size
    finally:
        out.unlink(missing_ok=True)


def measure(
    evidence: str | os.PathLike[str],
    volumes: Sequence[Volume],
    *,
    tool: fsdetect.ToolFn,
    workdir: Path,
) -> list[VolumeSpace]:
    """The space carving would read on each volume it would be run on."""
    spaces: list[VolumeSpace] = []
    for vol in volumes:
        if not carvable(vol):
            continue
        free = (
            _ntfs_free_bytes(str(evidence), vol, tool, workdir) if vol.fs_type == "ntfs" else None
        )
        how, _why = method(evidence, vol)
        if free is None:
            spaces.append(VolumeSpace(vol.index, vol.fs_type, vol.size_bytes, "volume", how))
        else:
            spaces.append(VolumeSpace(vol.index, vol.fs_type, free, "bitmap", how))
    return spaces


def total_bytes(spaces: Sequence[VolumeSpace]) -> int:
    return sum(s.unallocated_bytes for s in spaces)


def copied_bytes(spaces: Sequence[VolumeSpace]) -> int:
    """The part of ``total_bytes`` that is copied to the output drive first."""
    return sum(s.unallocated_bytes for s in spaces if s.method == COPY)
