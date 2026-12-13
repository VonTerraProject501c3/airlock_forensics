"""Module ``carve`` (tasks 4C.15, 4H.5, 4H.6). Runs only when the run's carve level is not ``no``
(task 4H.4): no preset brings it in.

For each volume with a known filesystem the carver works on the read-only target itself; no
copy of the unallocated space is made on the output drive:

1. The volume is handed to the tools as a source of its own (``extract.volume_source``): a
   kernel read-only loop device over the volume's bytes, or the target path when the volume
   starts at its first byte. Nothing is mounted.
2. PhotoRec carves images, video, audio, and documents into ``modules/carve/carved/v<N>/``
   (``/cmd``, paranoid mode, the file families below only) and is asked for free space only
   (``freespace``). Whether it could do that is read from its own log, per volume: a
   ``<fs>_remove_used_space`` line means it read the file system's allocation map and searched
   only unused space (scope ``free_space``); without that line it searched the whole volume
   (scope ``whole_volume``). The scope of each volume is recorded in ``run.json``.
3. A find whose SHA-256 is already among the files the hash triage read from the inventory is
   deleted and counted, and listed in ``modules/carve/dropped.jsonl``: it is a second copy of a
   file the run already has, with its name. Without triage batches nothing is dropped.
4. A find that PhotoRec put together from more than one run of sectors is marked ``partial``:
   it is not one contiguous piece of the drive and may hold another file's data.
5. bulk_extractor scans the same volume when it is installed (``modules/carve/bulk-v<N>/``);
   each find is a ``feature`` row (kind, value, offset), at most ``presets.BULK_FEATURE_CAP``
   per kind, with the number beyond that stated. The value is evidence text: data only.

Where the carver cannot read the target (an E01 image: PhotoRec 7.1 as packaged has no EWF
support; or a volume at an offset when the run is not root) the old way is used for that
volume and recorded as method ``copy``: ``blkls`` copies the unallocated clusters into
``modules/carve/export/unalloc-v<N>.blkls`` after checking the output drive has room, the
tools work on the copy, and the copy is deleted when carving of that volume ends (its SHA-256
is kept in the ``unallocated_copy`` row).

Carved files are listed in ``modules/carve/carved.jsonl`` in the inventory index format
(``volume_index`` -1, ``inode`` "", ``carved_path`` relative to the run folder,
``source_volume``, ``offset_bytes`` from the start of the volume, or of the unallocated copy
when ``carve_method`` is ``copy``, ``sector_ranges``, ``partial``).

6. Because this module runs after the media modules, it then hands its carved files to them
   (``media.process_carved``): images and videos are screened in place, and any carved image
   or video that is flagged, cannot be screened, or is of a type the screening step does not
   read is deleted at once (plan 4B.17), with a ``carved_media_removed`` row that keeps its
   hashes; its ``carved.jsonl`` line is marked ``removed``. Cleared images and videos, audio,
   and documents get the same metadata, transcript, and description rows as live files.
   Screening runs whatever the preset's module list: it is a safety step, not an analysis.

Levels (task 4H.6; option ``carve``). ``all`` keeps every find, as above. ``index`` and
``chosen`` list every find in ``modules/carve/carve-index.jsonl`` and keep none, or only the
kinds named in the option ``carve_pick``: PhotoRec may write at most ``INDEX_FILE_CAP`` per
find, and while it runs each find it reports in ``report.xml`` is hashed and deleted
(``Indexer``), so the scratch use stays under ``SCRATCH_BUDGET`` whatever the drive; over
it the carver is stopped and the volume lists nothing. A find cut at the cap is hashed from
its sectors on the read-only source. A kept find is written again from its recorded sectors
(``write_find``) and kept only when its SHA-256 equals the recorded one.

Both ``export/`` and ``carved/`` are removed by the end-of-run purge (4C.19).
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import heapq
import json
import os
import re
import shutil
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from airlock_common import hashing, jsonio, proc
from forensic_analyze import carveplan, extract, media, presets
from forensic_analyze.api import Module, ModuleContext, ModuleResult, Volume, sorted_rows
from forensic_analyze.csvsafe import display_escape
from forensic_analyze.inventory_index import carved_path, iter_files, write_index

VERSION = "carve 3"
GIB = 1024**3
SKIP_FS = carveplan.SKIP_FS
# PhotoRec file families. Names checked against PhotoRec 7.1 (Ubuntu 24.04): "riff" covers AVI
# and WAV, "mov" covers MP4, M4A, 3GP and HEIF, "zip" covers the Office XML formats, "doc" the
# older OLE formats. Plain text is left out on purpose: it yields thousands of fragments.
FAMILIES: dict[str, tuple[str, ...]] = {
    "images": ("jpg", "png", "gif", "bmp", "tif"),
    "video": ("mov", "mkv", "riff", "asf", "mpg", "flv"),
    "audio": ("mp3", "ogg", "flac"),
    "documents": ("pdf", "doc", "zip"),
}
EXT_FAMILY = {
    **{e: "images" for e in ("jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic")},
    **{
        e: "video"
        for e in (
            "mov",
            "mp4",
            "m4v",
            "3gp",
            "mkv",
            "webm",
            "avi",
            "wmv",
            "asf",
            "mpg",
            "mpeg",
            "flv",
        )
    },
    **{e: "audio" for e in ("mp3", "ogg", "flac", "wav", "m4a", "wma", "opus")},
    **{
        e: "documents"
        for e in ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "zip", "rtf", "txt")
    },
}
_PHOTOREC_NAME = re.compile(r"^[ft](\d+)(?:_[^.]*)?\.", re.IGNORECASE)
# PhotoRec's log: one line per file ("<path>\t <first>-<last> [<first>-<last> ...]", sectors),
# the sector size, and one "<fs>_remove_used_space" line when it read an allocation map.
_LOG_FILE = re.compile(r"^(?P<path>\S.*?)\t\s*(?P<ranges>\d+-\d+(?:\s+\d+-\d+)*)\s*$")
_LOG_USED = re.compile(r"^(?P<fs>[a-z0-9]+)_remove_used_space\b")
_LOG_SECTOR = re.compile(r"\bsector size=(\d+)")
LOG_NAME = "photorec.log"
DROPPED_NAME = "dropped.jsonl"
INDEX_NAME = "carve-index.jsonl"
# Levels "index" and "chosen" (task 4H.6): the most the carver may write per find, and the most
# that may wait in the scratch folder before the carver is stopped.
INDEX_FILE_CAP = presets.CARVE_INDEX_FILE_CAP
SCRATCH_BUDGET = presets.CARVE_INDEX_SCRATCH_BYTES
# PhotoRec's report.xml (DFXML): one <fileobject> per find, written as the find is closed.
_XML_OBJECT = re.compile(rb"<fileobject>(.*?)</fileobject>", re.DOTALL)
_XML_NAME = re.compile(rb"<filename>([^<]+)</filename>")
_XML_SIZE = re.compile(rb"<filesize>(\d+)</filesize>")
_XML_RUN = re.compile(rb"<byte_run\b[^>]*\bimg_offset='(\d+)'[^>]*\blen='(\d+)'")
_XML_SECTOR = re.compile(rb"<sectorsize>(\d+)</sectorsize>")
_READ = 1024 * 1024
SCOPE_FREE = "free_space"
SCOPE_WHOLE = "whole_volume"
SCOPE_COPY = "unallocated_copy"


def photorec_cmd(
    families: dict[str, tuple[str, ...]] = FAMILIES, *, free_only: bool = False
) -> str:
    """The ``/cmd`` script: no partition table, paranoid, only the chosen file types, search.

    ``free_only`` asks for unused space only; PhotoRec falls back to the whole source by itself
    where it cannot read the file system, and says which in its log.
    """
    parts = [
        "partition_none",
        "options",
        "paranoid",
        "keep_corrupted_file_no",
        "fileopt",
        "everything",
        "disable",
    ]
    for exts in families.values():
        for ext in exts:
            parts += [ext, "enable"]
    parts += ["freespace" if free_only else "wholespace", "search"]
    return ",".join(parts)


@dataclass
class PhotorecLog:
    """What PhotoRec's log says: the map it read (if any), sector size, sectors per file."""

    used_space_fs: str = ""
    sector_size: int = 512
    ranges: dict[str, list[tuple[int, int]]] = field(default_factory=dict)


def parse_log(path: Path) -> PhotorecLog:
    log = PhotorecLog()
    if not path.is_file():
        return log
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            m = _LOG_FILE.match(line)
            if m:
                pairs = [tuple(int(n) for n in r.split("-")) for r in m.group("ranges").split()]
                log.ranges[Path(m.group("path")).name] = [(a, b) for a, b in pairs]
                continue
            m = _LOG_USED.match(line)
            if m:
                log.used_space_fs = m.group("fs")
                continue
            m = _LOG_SECTOR.search(line)
            if m and int(m.group(1)) > 0:
                log.sector_size = int(m.group(1))
    return log


def _ranges_for(log: PhotorecLog, name: str) -> list[tuple[int, int]]:
    """The sector runs of a carved file; PhotoRec may rename a file after logging it."""
    if name in log.ranges:
        return log.ranges[name]
    m = _PHOTOREC_NAME.match(name)
    if not m:
        return []
    prefix = name[0].lower() + m.group(1)
    for logged, ranges in log.ranges.items():
        if logged.lower().startswith(prefix) and logged[len(prefix) : len(prefix) + 1] in "._":
            return ranges
    return []


def inventory_hashes(ctx: ModuleContext) -> set[bytes] | None:
    """SHA-256 of every inventory file the hash triage read, or None when it kept no batches.

    Lines for carved files (a module run again in the same run folder) are left out: a find
    must not be dropped because of itself.
    """
    batches = sorted((ctx.run_dir / "modules" / "malware" / "triage").glob("batch-*.csv"))
    if not batches:
        return None
    known: set[bytes] = set()
    for batch in batches:
        with open(batch, encoding="utf-8-sig", newline="") as fh:
            for rec in csv.DictReader(fh):
                digest = (rec.get("sha256") or "").strip().lower()
                if len(digest) != 64 or "modules/carve/" in (rec.get("path") or ""):
                    continue
                try:
                    known.add(bytes.fromhex(digest))
                except ValueError:
                    continue
    return known


def free_bytes_ntfs(ctx: ModuleContext, vol: Volume) -> int | None:
    """Unallocated bytes from ``$Bitmap`` (one bit per cluster, 0 = free)."""
    try:
        path = extract.extract_system_file(ctx, vol, "$Bitmap")
    except extract.ExtractError:
        return None
    cs = extract.cluster_size(ctx, vol)
    clusters = vol.size_bytes // cs if vol.size_bytes else None
    return carveplan.free_clusters(path, clusters) * cs


def needed_bytes(ctx: ModuleContext, vol: Volume) -> int:
    if vol.fs_type == "ntfs":
        free = free_bytes_ntfs(ctx, vol)
        if free is not None:
            return free
    return vol.size_bytes


def _row(**kw: Any) -> dict[str, Any]:
    return {"category": "carve", "derivation": "observed", **kw}


@dataclass
class Job:
    """One run of the module: what it counts and what it writes at the end."""

    counts: Counter[str] = field(default_factory=Counter)
    index_lines: list[dict[str, Any]] = field(default_factory=list)
    dropped: list[dict[str, Any]] = field(default_factory=list)
    volumes: list[dict[str, Any]] = field(default_factory=list)
    known: set[bytes] | None = None
    level: str = "all"
    picks: frozenset[str] = frozenset()
    entries: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Pass:
    """One PhotoRec pass over one volume: what its finds are listed with."""

    ctx: ModuleContext
    vol: Volume
    job: Job
    record: dict[str, Any]
    source: str
    place: str
    version: str


@dataclass
class Find:
    """One file the carver found, hashed and no longer on the output drive."""

    name: str
    size: int
    ranges: list[tuple[int, int]]
    sector_size: int
    sha256: str
    md5: str
    over_cap: bool = False
    from_source: bool = False


def read_ranges(
    source: str, sector_size: int, ranges: list[tuple[int, int]], size: int
) -> Iterator[bytes]:
    """The first ``size`` bytes of the runs of sectors ``ranges`` (first-last) of ``source``."""
    left = size
    with open(source, "rb", buffering=0) as fh:
        for first, last in ranges:
            fh.seek(first * sector_size)
            run = (last - first + 1) * sector_size
            while run > 0 and left > 0:
                chunk = fh.read(min(_READ, run, left))
                if not chunk:
                    return
                run -= len(chunk)
                left -= len(chunk)
                yield chunk


def _digests(chunks: Iterator[bytes]) -> tuple[str, str, int]:
    sha, md5, n = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
    for chunk in chunks:
        sha.update(chunk)
        md5.update(chunk)
        n += len(chunk)
    return sha.hexdigest(), md5.hexdigest(), n


def _tree_bytes(folder: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(folder):
        for name in files:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(root, name)).st_size
    return total


class Indexer:
    """Uses up the carver's finds while it runs (levels ``index`` and ``chosen``, task 4H.6).

    PhotoRec adds one ``<fileobject>`` to ``report.xml`` as it closes each find (its log is
    buffered and comes later). Every tick reads the new ones, hashes the files they name and
    deletes them, so the scratch folder holds the find being written and whatever arrived
    since the last tick, never the whole harvest. A find the size limit cut short is hashed
    from the source instead: PhotoRec still records its full size and where its bytes lie.
    """

    def __init__(self, out: Path, source: str, *, cap: int, budget: int) -> None:
        self.out = out
        self.source = source
        self.cap = cap
        self.budget = budget
        self.finds: list[Find] = []
        self.sector_size = 512
        self.peak_bytes = 0
        self.over_budget = False
        self._pos = 0
        self._buf = b""

    def tick(self) -> bool:
        """Called while the carver runs; False stops it (the scratch budget was passed)."""
        if self._over():
            return False
        self._consume()
        return not self._over()

    def _over(self) -> bool:
        used = _tree_bytes(self.out)
        self.peak_bytes = max(self.peak_bytes, used)
        if used > self.budget:
            self.over_budget = True
        return self.over_budget

    def finish(self, log: PhotorecLog) -> list[Find]:
        """After the carver ended: the rest of the report, then any file it did not report."""
        self._consume()
        for f in sorted(p for p in self.out.rglob("*") if p.is_file()):
            if f.name in {"report.xml", LOG_NAME}:
                continue
            self._take(f.name, None, _ranges_for(log, f.name), log.sector_size, f)
        self.finds.sort(key=lambda x: (x.ranges[0][0] if x.ranges else -1, x.name))
        return self.finds

    def _consume(self) -> None:
        reports = sorted(self.out.glob("recup*/report.xml"))
        if not reports:
            return
        try:
            with open(reports[0], "rb") as fh:
                fh.seek(self._pos)
                data = fh.read()
        except OSError:
            return
        self._pos += len(data)
        self._buf += data
        m = _XML_SECTOR.search(self._buf)
        if m and int(m.group(1)) > 0:
            self.sector_size = int(m.group(1))
        end = 0
        for obj in _XML_OBJECT.finditer(self._buf):
            end = obj.end()
            body = obj.group(1)
            name, size = _XML_NAME.search(body), _XML_SIZE.search(body)
            if not name:
                continue
            ss = self.sector_size
            ranges = [
                (int(off) // ss, (int(off) + int(length) - 1) // ss)
                for off, length in _XML_RUN.findall(body)
                if int(length) > 0
            ]
            self._take(
                name.group(1).decode("utf-8", "replace"),
                int(size.group(1)) if size else None,
                ranges,
                ss,
                None,
            )
            if self._over():
                break
        if end:
            self._buf = self._buf[end:]

    def _find_file(self, name: str) -> Path | None:
        hits = sorted(self.out.glob(f"recup*/{glob_escape(name)}"))
        if not hits:
            m = _PHOTOREC_NAME.match(name)
            if m:  # renamed after it was reported
                hits = sorted(self.out.glob(f"recup*/{name[0]}{m.group(1)}[._]*"))
        return hits[0] if hits else None

    def _take(
        self,
        name: str,
        reported: int | None,
        ranges: list[tuple[int, int]],
        sector_size: int,
        path: Path | None,
    ) -> None:
        f = path or self._find_file(name)
        on_disk = f.stat().st_size if f is not None else 0
        size = reported if reported is not None else on_disk
        whole = f is not None and on_disk >= size
        if whole and f is not None:
            hashes = hashing.hash_file(f, ("sha256", "md5"))
            sha, md5, size = hashes["sha256"], hashes["md5"], on_disk
        elif ranges:
            # Cut at the size limit, or gone: its bytes are read where the carver found them.
            sha, md5, got = _digests(read_ranges(self.source, sector_size, ranges, size))
            if got != size:
                sha = md5 = ""
        else:
            sha = md5 = ""
        if f is not None:
            name = f.name
            f.unlink(missing_ok=True)
        self.finds.append(
            Find(
                name,
                size,
                ranges,
                sector_size,
                sha,
                md5,
                over_cap=f is not None and not whole,
                from_source=not whole,
            )
        )


def glob_escape(name: str) -> str:
    return "".join(f"[{c}]" if c in "*?[" else c for c in name)


def carve_volume(ctx: ModuleContext, vol: Volume, job: Job) -> list[dict[str, Any]]:
    how, why = carveplan.method(ctx.target.path, vol)
    need = needed_bytes(ctx, vol)
    record: dict[str, Any] = {
        "index": vol.index,
        "fs_type": vol.fs_type,
        "method": how,
        "method_reason": why,
        "scope": "",
        "allocation_map_read_by_carver": False,
    }
    job.volumes.append(record)
    if how == carveplan.IN_PLACE:
        try:
            with extract.volume_source(ctx, vol) as (source, devices):
                return _carve_source(
                    ctx, vol, job, record, source=source, devices=devices, need=need
                )
        except extract.ExtractError as exc:
            if job.volumes[-1].get("scope"):
                raise
            record.update(method=carveplan.COPY, method_reason=str(exc))
    return _carve_copy(ctx, vol, job, record, need)


def _room(
    ctx: ModuleContext, vol: Volume, need: int, copied: int, level: str = "all"
) -> dict[str, Any] | None:
    """A ``carve_skipped`` row when the output drive has not the room, else None."""
    room = presets.carve_estimate(level, need, copied).output_bytes
    free = shutil.disk_usage(ctx.workdir).free
    if room <= free:
        return None
    doing = "Listing what is found" if level == "index" else "Keeping what is found"
    what = f"Copying its unallocated space and {doing[0].lower()}{doing[1:]}" if copied else doing
    return _row(
        artifact_type="carve_skipped",
        message=(
            f"Volume {vol.index}: carving skipped. {what} needs about {room // 1024**2} MiB "
            f"(1 GiB of it spare), and the output drive has {free // 1024**2} MiB free. "
            "Use a larger output drive."
        ),
        source_tool="forensic-analyze",
        tool_version=VERSION,
        parser="carve",
        inode_ref=f"v{vol.index}:unallocated",
    )


def _carve_source(
    ctx: ModuleContext,
    vol: Volume,
    job: Job,
    record: dict[str, Any],
    *,
    source: str,
    devices: list[str],
    need: int,
) -> list[dict[str, Any]]:
    """Carve the volume where it is: ``source`` is read-only and nothing is copied first."""
    short = _room(ctx, vol, need, 0, job.level)
    if short:
        record["scope"] = "skipped"
        return [short]
    rows: list[dict[str, Any]] = []
    record["scope"] = SCOPE_WHOLE
    if shutil.which("photorec"):
        rows.extend(_photorec(ctx, vol, source, job, record, devices=devices, free_only=True))
    else:
        rows.append(_missing("photorec", vol, "PhotoRec (testdisk package) is not installed"))
    if shutil.which("bulk_extractor"):
        rows.extend(_bulk(ctx, vol, source, job.counts, devices=devices, where="volume"))
    else:
        rows.append(_missing("bulk_extractor", vol, "bulk_extractor is not installed"))
    return rows


def _carve_copy(
    ctx: ModuleContext, vol: Volume, job: Job, record: dict[str, Any], need: int
) -> list[dict[str, Any]]:
    """The fallback: copy the unallocated space to the output drive and carve the copy."""
    rows: list[dict[str, Any]] = []
    short = _room(ctx, vol, need, need, job.level)
    if short:
        record["scope"] = "skipped"
        return [short]
    record["scope"] = SCOPE_COPY
    export = ctx.workdir / "export"
    export.mkdir(parents=True, exist_ok=True)
    unalloc = export / f"unalloc-v{vol.index}.blkls"
    cp = ctx.tool(extract.tsk_argv("blkls", ctx, vol), stdout_path=unalloc)
    if cp.returncode != 0:
        unalloc.unlink(missing_ok=True)
        raise extract.ExtractError(f"blkls exited {cp.returncode}: {extract._last_line(cp.stderr)}")
    size = unalloc.stat().st_size
    digest = hashing.sha256_file(unalloc)
    rows.append(
        _row(
            artifact_type="unallocated_copy",
            message=(
                f"Volume {vol.index}: the carver cannot read this target where it is "
                f"({record['method_reason']}), so its unallocated space was copied for carving "
                f"({size} bytes); the copy is deleted when carving ends."
            ),
            source_tool="sleuthkit",
            tool_version=ctx.tool_version("blkls"),
            parser="tsk.blkls",
            inode_ref=f"v{vol.index}:unallocated",
            size_bytes=size,
            sha256=digest,
            source_record=f"{extract.relative(ctx, unalloc)}#all",
        )
    )
    job.counts["unallocated_bytes"] += size
    try:
        if size == 0:
            return rows
        if shutil.which("photorec"):
            rows.extend(_photorec(ctx, vol, str(unalloc), job, record))
        else:
            rows.append(_missing("photorec", vol, "PhotoRec (testdisk package) is not installed"))
        if shutil.which("bulk_extractor"):
            rows.extend(_bulk(ctx, vol, str(unalloc), job.counts))
        else:
            rows.append(_missing("bulk_extractor", vol, "bulk_extractor is not installed"))
        return rows
    finally:
        # The raw copy of unallocated space can hold anything, including media that screening
        # would remove. It is deleted as soon as carving ends; its SHA-256 stays in the row
        # above, and blkls on the evidence recreates it byte for byte.
        unalloc.unlink(missing_ok=True)
        ctx.log("unallocated_copy_deleted", volume=vol.index, sha256=digest, size_bytes=size)


def _missing(tool: str, vol: Volume, why: str) -> dict[str, Any]:
    return _row(
        artifact_type="carve_tool_missing",
        message=f"Volume {vol.index}: {why}; that carving step did not run.",
        source_tool="forensic-analyze",
        tool_version=VERSION,
        parser=tool,
        inode_ref=f"v{vol.index}:unallocated",
    )


def _photorec(
    ctx: ModuleContext,
    vol: Volume,
    source: str,
    job: Job,
    record: dict[str, Any],
    *,
    devices: list[str] | None = None,
    free_only: bool = False,
) -> list[dict[str, Any]]:
    out = ctx.workdir / "carved" / f"v{vol.index}"
    if out.exists():
        shutil.rmtree(out)
    extract.tool_dir(ctx, out)
    log_path = out / LOG_NAME
    argv = [
        "photorec",
        "/log",
        "/logname",
        str(log_path),
        "/d",
        str(out / "recup"),
        "/cmd",
        source,
        photorec_cmd(free_only=free_only),
    ]
    version = ctx.tool_version("photorec")
    indexer: Indexer | None = None
    if job.level == "all":
        cp = ctx.tool(argv, devices=tuple(devices or ()))
    else:
        indexer = Indexer(out, source, cap=INDEX_FILE_CAP, budget=SCRATCH_BUDGET)
        try:
            cp = ctx.tool(
                argv,
                devices=tuple(devices or ()),
                file_bytes=indexer.cap,
                watch=indexer.tick,
            )
        except proc.ToolError as exc:
            if not indexer.over_budget:
                raise
            # Fail closed: nothing of a half-read volume is listed, and its scratch is emptied.
            shutil.rmtree(out, ignore_errors=True)
            job.counts["volumes_stopped_over_budget"] += 1
            return [
                _row(
                    artifact_type="carve_failed",
                    message=(
                        f"Volume {vol.index}: carving was stopped. The files waiting to be "
                        f"hashed passed the fixed scratch budget of {indexer.budget // 1024**2} "
                        "MiB, so nothing from this volume is listed. Carve it at level 'all' "
                        "on an output drive with room."
                    ),
                    source_tool="photorec",
                    tool_version=version,
                    parser="photorec",
                    text=str(exc),
                    inode_ref=f"v{vol.index}:unallocated",
                )
            ]
    rows: list[dict[str, Any]] = []
    if cp.returncode != 0:
        if indexer is not None:
            shutil.rmtree(out, ignore_errors=True)
        return [
            _row(
                artifact_type="carve_failed",
                message=f"Volume {vol.index}: PhotoRec failed (exit {cp.returncode}).",
                source_tool="photorec",
                tool_version=version,
                parser="photorec",
                text=extract._last_line(cp.stderr) or None,
            )
        ]
    log = parse_log(log_path)
    in_place = record["method"] == carveplan.IN_PLACE
    if in_place:
        mapped = bool(free_only and log.used_space_fs)
        record["allocation_map_read_by_carver"] = mapped
        record["scope"] = SCOPE_FREE if mapped else SCOPE_WHOLE
        job.counts["volumes_free_space_only" if mapped else "volumes_searched_whole"] += 1
        rows.append(_scope_row(vol, mapped, log.used_space_fs, version))
    place = (
        "unallocated space"
        if record["scope"] in {SCOPE_FREE, SCOPE_COPY}
        else "the whole space (used and unused)"
    )
    w = Pass(ctx, vol, job, record, source, place, version)
    if indexer is not None:
        finds = indexer.finish(log)
        record["scratch_peak_bytes"] = indexer.peak_bytes
        rows.extend(_indexed(w, finds))
        return rows
    for f in sorted(p for p in out.rglob("*") if p.is_file()):
        if f.name in {"report.xml", LOG_NAME}:
            continue
        ext = f.suffix.lower().lstrip(".")
        family = EXT_FAMILY.get(ext, "other")
        m = _PHOTOREC_NAME.match(f.name)
        offset = int(m.group(1)) * log.sector_size if m else None
        ranges = _ranges_for(log, f.name)
        size = f.stat().st_size
        hashes = hashing.hash_file(f, ("sha256", "md5"))
        if _drop_known(w, f.name, family, offset, size, hashes=hashes):
            # A second copy of a file the inventory already has, with its name and times.
            f.unlink()
            continue
        rows.append(_keep(w, f, family, offset, ranges, hashes=hashes))
    return rows


def _drop_known(
    w: Pass, name: str, family: str, offset: int | None, size: int, *, hashes: dict[str, str]
) -> bool:
    """True, and listed as dropped, when the inventory already has a file with this hash."""
    sha256 = hashes["sha256"]
    if w.job.known is None or not sha256 or bytes.fromhex(sha256) not in w.job.known:
        return False
    w.job.counts["dropped_in_inventory"] += 1
    w.job.dropped.append(
        {
            "family": family,
            "md5": hashes["md5"],
            "name": name,
            "offset_bytes": offset,
            "sha256": sha256,
            "size_bytes": size,
            "source_volume": w.vol.index,
        }
    )
    return True


def _keep(
    w: Pass,
    f: Path,
    family: str,
    offset: int | None,
    ranges: list[tuple[int, int]],
    *,
    hashes: dict[str, str],
    entry_id: str = "",
) -> dict[str, Any]:
    """List a carved file that stays on the output drive; returns its ``carved_file`` row."""
    partial = len(ranges) > 1
    rel = extract.relative(w.ctx, f)
    size = f.stat().st_size
    line = {
        "volume_index": -1,
        "inode": "",
        "path": "/" + rel,
        "carved_path": rel,
        "size_bytes": size,
        "allocated": False,
        "deleted": True,
        "mtime": None,
        "atime": None,
        "ctime": None,
        "crtime": None,
        "source_volume": w.vol.index,
        "offset_bytes": offset,
        "family": family,
        "sha256": hashes["sha256"],
        "carve_method": w.record["method"],
        "sector_ranges": [list(r) for r in ranges],
        "partial": partial,
    }
    if entry_id:
        line["carve_id"] = entry_id
    w.job.index_lines.append(line)
    w.job.counts[f"carved_{family}"] += 1
    if partial:
        w.job.counts["carved_partial"] += 1
    return _row(
        artifact_type="carved_file",
        message=(
            f"File carved by PhotoRec from {w.place} of volume {w.vol.index} "
            f"({family}). Carved files have no name, folder, or times.{_partial_note(ranges)}"
        ),
        source_tool="photorec",
        tool_version=w.version,
        parser="photorec",
        path="/" + rel,
        filename=f.name,
        size_bytes=size,
        sha256=hashes["sha256"],
        md5=hashes["md5"],
        allocated=False,
        label="partial" if partial else None,
        inode_ref=f"v{w.vol.index}:carved",
        source_record=f"{rel}#offset={offset}" if offset is not None else f"{rel}#0",
    )


def _partial_note(ranges: list[tuple[int, int]]) -> str:
    if len(ranges) <= 1:
        return ""
    return (
        f" Partial: put together from {len(ranges)} separate runs of sectors, so it is not "
        "one contiguous piece of the drive and may hold another file's data."
    )


def _indexed(w: Pass, finds: list[Find]) -> list[dict[str, Any]]:
    """Levels ``index`` and ``chosen``: list every find; write out only the picked ones."""
    rows: list[dict[str, Any]] = []
    job, vol = w.job, w.vol
    index_rel = extract.relative(w.ctx, w.ctx.workdir / INDEX_NAME)
    seen: Counter[str] = Counter()
    for find in finds:
        ext = Path(find.name).suffix.lower().lstrip(".")
        family = EXT_FAMILY.get(ext, "other")
        m = _PHOTOREC_NAME.match(find.name)
        first = find.ranges[0][0] if find.ranges else (int(m.group(1)) if m else None)
        offset = first * find.sector_size if first is not None else None
        hashes = {"sha256": find.sha256, "md5": find.md5}
        if _drop_known(w, find.name, family, offset, find.size, hashes=hashes):
            continue
        base = f"v{vol.index}-{first if first is not None else 'x'}"
        seen[base] += 1
        entry_id = base if seen[base] == 1 else f"{base}-{seen[base]}"
        partial = len(find.ranges) > 1
        entry: dict[str, Any] = {
            "id": entry_id,
            "source_volume": vol.index,
            "carve_method": w.record["method"],
            "name": find.name,
            "type": ext,
            "family": family,
            "offset_bytes": offset,
            "size_bytes": find.size,
            "sector_size": find.sector_size,
            "sector_ranges": [list(r) for r in find.ranges],
            "partial": partial,
            "sha256": find.sha256,
            "md5": find.md5,
            "over_size_limit": find.over_cap,
            "hashed_from": "source" if find.from_source else "carved_file",
            "kept": False,
        }
        job.entries.append(entry)
        job.counts[f"indexed_{family}"] += 1
        if partial:
            job.counts["indexed_partial"] += 1
        if not find.sha256:
            job.counts["indexed_without_hash"] += 1
        notes = _partial_note(find.ranges)
        if find.over_cap:
            notes += (
                f" Larger than the carver was let write ({INDEX_FILE_CAP // 1024**2} MiB), "
                "so its hashes were taken from its sectors on the read-only source."
            )
        if not find.sha256:
            notes += " Its bytes could not be read back, so it has no hash and cannot be kept."
        rows.append(
            _row(
                artifact_type="carved_index_entry",
                message=(
                    f"File found by PhotoRec in {w.place} of volume {vol.index} ({family}), "
                    f"listed as {entry_id} and not kept: its type, place, size and hashes "
                    f"were recorded and its bytes deleted.{notes}"
                ),
                source_tool="photorec",
                tool_version=w.version,
                parser="photorec",
                filename=find.name,
                size_bytes=find.size,
                sha256=find.sha256 or None,
                md5=find.md5 or None,
                allocated=False,
                label="partial" if partial else None,
                inode_ref=f"v{vol.index}:carved",
                source_record=f"{index_rel}#id={entry_id}",
            )
        )
        if job.level == "chosen" and ({family, entry_id} & job.picks):
            rows.extend(_keep_chosen(w, entry, rows[-1]))
    return rows


def _keep_chosen(w: Pass, entry: dict[str, Any], listed: dict[str, Any]) -> list[dict[str, Any]]:
    """Write a picked find out again and list it as carved; a failure row when it cannot be."""
    entry_id = str(entry["id"])
    ranges = [(int(a), int(b)) for a, b in entry["sector_ranges"]]
    try:
        f = write_find(w.ctx, w.vol, w.source, entry)
    except extract.ExtractError as exc:
        w.job.counts["chosen_failed"] += 1
        return [
            _row(
                artifact_type="carve_failed",
                message=f"Volume {w.vol.index}: the chosen find {entry_id} was not kept.",
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="carve",
                filename=entry["name"],
                text=str(exc),
                inode_ref=f"v{w.vol.index}:carved",
                source_record=listed["source_record"],
            )
        ]
    entry["kept"] = True
    w.job.counts["chosen_kept"] += 1
    listed["message"] = listed["message"].replace(
        " and not kept: its type, place, size and hashes were recorded and its bytes deleted.",
        ". It was chosen, so it was written out again from its sectors and checked against "
        "its recorded SHA-256; see the carved_file row.",
    )
    hashes = {"sha256": entry["sha256"], "md5": entry["md5"]}
    return [
        _keep(
            w,
            f,
            str(entry["family"]),
            entry["offset_bytes"],
            ranges,
            hashes=hashes,
            entry_id=entry_id,
        )
    ]


def _write_listing(ctx: ModuleContext, job: Job) -> dict[str, Any]:
    """Write ``carve-index.jsonl``; returns what ``run.json`` says about it."""
    with open(ctx.workdir / INDEX_NAME, "w", encoding="utf-8", newline="\n") as fh:
        for entry in job.entries:
            fh.write(jsonio.dumps_line(entry) + "\n")
    details: dict[str, Any] = {
        "index": {
            "entries": len(job.entries),
            "file": f"modules/carve/{INDEX_NAME}",
            "file_limit_bytes": INDEX_FILE_CAP,
            "scratch_budget_bytes": SCRATCH_BUDGET,
        }
    }
    if job.level == "chosen":
        details["picked"] = sorted(job.picks)
    return details


def write_find(ctx: ModuleContext, vol: Volume, source: str, entry: dict[str, Any]) -> Path:
    """Write the find of ``entry`` out from ``source``; raises unless its SHA-256 matches."""
    want = str(entry.get("sha256") or "")
    ranges = [(int(a), int(b)) for a, b in entry.get("sector_ranges") or []]
    if not want or not ranges:
        raise extract.ExtractError(
            f"{entry['id']}: the index has no hash or no sectors for it, so it cannot be checked"
        )
    folder = ctx.workdir / "carved" / f"v{vol.index}" / "chosen"
    folder.mkdir(parents=True, exist_ok=True)
    suffix = f".{entry['type']}" if re.fullmatch(r"[a-z0-9]{1,8}", str(entry.get("type"))) else ""
    path = folder / f"{entry['id']}{suffix}"
    sha = hashlib.sha256()
    try:
        with open(path, "wb") as fh:
            for chunk in read_ranges(
                source, int(entry["sector_size"]), ranges, int(entry["size_bytes"])
            ):
                sha.update(chunk)
                fh.write(chunk)
    except OSError as exc:
        path.unlink(missing_ok=True)
        raise extract.ExtractError(f"{entry['id']}: {exc.strerror or exc}") from exc
    if sha.hexdigest() != want:
        path.unlink(missing_ok=True)
        raise extract.ExtractError(
            f"{entry['id']}: the bytes read from its sectors have SHA-256 {sha.hexdigest()}, "
            f"not the recorded {want}; the file was deleted"
        )
    return path


def _scope_row(vol: Volume, mapped: bool, fs: str, version: str) -> dict[str, Any]:
    if mapped:
        text = (
            f"Volume {vol.index} ({vol.fs_type}): the carver read the file system's allocation "
            f"map ({fs}) and searched only its unused space, on the read-only target itself."
        )
    else:
        text = (
            f"Volume {vol.index} ({vol.fs_type}): the carver could not read this file system's "
            "allocation map, so it searched the whole volume, used and unused, on the read-only "
            "target itself. Finds that are copies of files the run already has were dropped "
            "where the hash triage had read them."
        )
    return _row(
        artifact_type="carve_scope",
        message=text,
        source_tool="photorec",
        tool_version=version,
        parser="photorec",
        label=SCOPE_FREE if mapped else SCOPE_WHOLE,
        inode_ref=f"v{vol.index}:unallocated",
    )


def _bulk(
    ctx: ModuleContext,
    vol: Volume,
    source: str,
    counts: Counter[str],
    *,
    devices: list[str] | None = None,
    where: str = "unallocated",
) -> list[dict]:
    out = ctx.workdir / f"bulk-v{vol.index}"
    if out.exists():
        shutil.rmtree(out)
    cp = ctx.tool(["bulk_extractor", "-q", "-o", str(out), source], devices=tuple(devices or ()))
    if cp.returncode != 0:
        return [
            _row(
                artifact_type="carve_failed",
                message=f"Volume {vol.index}: bulk_extractor failed (exit {cp.returncode}).",
                source_tool="bulk_extractor",
                tool_version=ctx.tool_version("bulk_extractor"),
                parser="bulk_extractor",
            )
        ]
    place = (
        f"unallocated space of volume {vol.index}"
        if where == "unallocated"
        else f"volume {vol.index} (the whole volume, used and unused space)"
    )
    rows = []
    version = ctx.tool_version("bulk_extractor")
    for feat in sorted(out.glob("*.txt")):
        if feat.name.endswith(("_histogram.txt", "_stopped.txt")) or feat.name == "report.txt":
            continue
        n, first = read_features(feat)
        if not n:
            continue
        kind = feat.stem
        rel = extract.relative(ctx, feat)
        counts[f"bulk_{kind}"] += n
        counts["feature_rows"] += len(first)
        beyond = n - len(first)
        rows.append(
            _row(
                artifact_type="bulk_extractor_features",
                message=(
                    f"bulk_extractor found {n} '{kind}' features in {place}. "
                    + (
                        f"The first {len(first)} by offset each have a 'feature' row; the other "
                        f"{beyond} are in the feature file only."
                        if beyond
                        else "Each has a 'feature' row."
                    )
                ),
                source_tool="bulk_extractor",
                tool_version=version,
                parser="bulk_extractor",
                label=kind,
                inode_ref=f"v{vol.index}:{where}",
                source_record=f"{rel}#all",
            )
        )
        rows.extend(
            _row(
                artifact_type="feature",
                message=f"bulk_extractor: a '{kind}' feature at offset {pos} of {place}.",
                source_tool="bulk_extractor",
                tool_version=version,
                parser="bulk_extractor",
                label=kind,
                text=value,
                inode_ref=f"v{vol.index}:{where}",
                source_record=f"{rel}#offset={pos}",
            )
            for _at, pos, value in first
        )
    return rows


# Where bulk_extractor found a feature: a byte offset, then the decoders it went through
# (``4096`` or ``4096-GZIP-12``). Anything else in that column is not a feature line.
_FEATURE_POS = re.compile(r"^([0-9]+)(?:-[0-9A-Za-z_]+)*$")


def read_features(path: Path) -> tuple[int, list[tuple[int, str, str]]]:
    """Count the finds in a bulk_extractor feature file and return the first ones by offset.

    Each is ``(byte offset, position as written, value)``. The value is text from the
    evidence: it is escaped for display and cut to ``presets.BULK_VALUE_CHARS``, and is only
    ever data. At most ``presets.BULK_FEATURE_CAP`` are returned, whatever the file's size.
    """

    def finds() -> Iterator[tuple[int, str, str]]:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("#") or not line.strip():
                    continue
                cols = line.rstrip("\r\n").split("\t", 2)
                m = _FEATURE_POS.match(cols[0])
                if m is None or len(cols) < 2:
                    continue
                value = display_escape(cols[1])
                if len(value) > presets.BULK_VALUE_CHARS:
                    value = value[: presets.BULK_VALUE_CHARS] + " [cut]"
                yield int(m.group(1)), cols[0], value

    total = 0

    def counted() -> Iterator[tuple[int, str, str]]:
        nonlocal total
        for find in finds():
            total += 1
            yield find

    first = heapq.nsmallest(presets.BULK_FEATURE_CAP, counted())
    return total, first


def screen_carved(ctx: ModuleContext, counts: Counter[str]) -> dict[str, str]:
    """Run the media modules over the carved files; returns ``{carved_path: why}`` removed."""
    from forensic_analyze.modules import audio, documents, images, video  # noqa: PLC0415

    if not any(True for _ in iter_files(ctx.run_dir, include_carved=True, volume_index=-1)):
        return {}
    for k, v in media.process_carved(
        ctx, [images.MODULE, video.MODULE, audio.MODULE, documents.MODULE]
    ).items():
        counts[f"media_{k}"] += v
    return {
        str(e.get("carved_path")): str(e["removed"])
        for e in iter_files(ctx.run_dir, include_carved=True, volume_index=-1)
        if e.get("removed")
    }


class Carve(Module):
    name = "carve"
    title = "Carving unallocated space"
    fs_types = None
    order = 110
    description = "PhotoRec and bulk_extractor over unused space, in place (only when chosen)."

    def run(self, ctx: ModuleContext) -> ModuleResult:
        level = str(ctx.options.get("carve") or "no")
        if level == "no":
            return ModuleResult("skipped", "carving was not chosen for this run")
        if level not in presets.CARVE_LEVELS:
            return ModuleResult("failed", f"unknown carve level {level!r}")
        picks = frozenset(str(p) for p in ctx.options.get("carve_pick") or ())
        rows: list[dict[str, Any]] = []
        job = Job(known=inventory_hashes(ctx), level=level, picks=picks)
        counts = job.counts
        for vol in ctx.target.volumes:
            if vol.fs_type in SKIP_FS or vol.bitlocker:
                continue
            try:
                rows.extend(carve_volume(ctx, vol, job))
            except extract.ExtractError as exc:
                rows.append(
                    _row(
                        artifact_type="carve_failed",
                        message=f"Volume {vol.index}: carving failed.",
                        source_tool="forensic-analyze",
                        tool_version=VERSION,
                        parser="carve",
                        text=str(exc),
                    )
                )
        write_index(carved_path(ctx.run_dir), job.index_lines)
        with open(ctx.workdir / DROPPED_NAME, "w", encoding="utf-8", newline="\n") as fh:
            for item in job.dropped:
                fh.write(jsonio.dumps_line(item) + "\n")
        details: dict[str, Any] = {
            "duplicates": "dropped" if job.known is not None else "not_checked",
            "level": level,
            "volumes": job.volumes,
        }
        if level != "all":
            details.update(_write_listing(ctx, job))
        if job.dropped:
            rows.append(
                _row(
                    artifact_type="carve_duplicates_dropped",
                    message=(
                        f"{len(job.dropped)} carved files were dropped: each has the same "
                        "SHA-256 as a file the run already lists with its name. They are "
                        f"listed in modules/carve/{DROPPED_NAME}."
                    ),
                    source_tool="forensic-analyze",
                    tool_version=VERSION,
                    parser="carve",
                    source_record=f"{extract.relative(ctx, ctx.workdir / DROPPED_NAME)}#all",
                )
            )
        try:
            removed = screen_carved(ctx, counts)
        except media.Escalated as exc:
            return ModuleResult("failed", str(exc), dict(sorted(counts.items())), details)
        _emit(ctx, rows, removed)
        return ModuleResult("ok", counts=dict(sorted(counts.items())), details=details)


def _emit(ctx: ModuleContext, rows: list[dict[str, Any]], removed: dict[str, str]) -> None:
    """Emit the module's rows in a fixed order, noting the carved files screening deleted."""
    for r in rows:
        rel = str(r.get("path", ""))[1:]
        if r.get("artifact_type") == "carved_file" and rel in removed:
            r["message"] += (
                f" Deleted after screening ({removed[rel]}); see the carved_media_removed row."
            )
            r["source_record"] = None
    ordered = sorted_rows(
        [{k: v for k, v in r.items() if v is not None} for r in rows],
        "inode_ref",
        "path",
        "artifact_type",
    )
    for r in ordered:
        ctx.emit(r)


def load_listing(workdir: Path) -> list[dict[str, Any]]:
    """The entries of ``carve-index.jsonl`` in ``workdir``; empty when there is none."""
    path = workdir / INDEX_NAME
    if not path.is_file():
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _not_readable(vol_index: int, entry: dict[str, Any], why: str) -> dict[str, Any]:
    return _row(
        artifact_type="carve_failed",
        message=f"Volume {vol_index}: the chosen find {entry['id']} was not kept.",
        source_tool="forensic-analyze",
        tool_version=VERSION,
        parser="carve",
        filename=entry.get("name"),
        text=why,
        inode_ref=f"v{vol_index}:carved",
        source_record=f"modules/carve/{INDEX_NAME}#id={entry['id']}",
    )


class CarveMore(Module):
    """Keep finds a finished run only listed (task 4H.7): ``forensic-analyze --carve RUN_DIR``.

    Works from ``carve-index.jsonl`` alone; the carver does not run again. The finds named by
    the options ``carve_ids`` (entry ids) and ``carve_pick`` (kinds) are written out from their
    recorded sectors on the read-only target, each kept only when its SHA-256 equals the
    recorded one, then screened like any carved file. Its rows are added to the module's
    earlier ones (``appends``).
    """

    name = "carve"
    title = "Keeping chosen carved finds"
    fs_types = None
    order = 110
    description = "Writes chosen finds of the carve index out from their recorded sectors."
    appends = True

    def run(self, ctx: ModuleContext) -> ModuleResult:
        entries = load_listing(ctx.workdir)
        if not entries:
            return ModuleResult("failed", f"this run has no modules/carve/{INDEX_NAME}")
        ids = [str(i) for i in ctx.options.get("carve_ids") or ()]
        kinds = frozenset(str(p) for p in ctx.options.get("carve_pick") or ())
        unknown = sorted(set(ids) - {str(e["id"]) for e in entries})
        if unknown:
            return ModuleResult(
                "failed", f"not in the carve index of this run: {', '.join(unknown[:10])}"
            )
        wanted = [e for e in entries if str(e["id"]) in ids or e.get("family") in kinds]
        job = Job(level="chosen", picks=kinds)
        job.counts["already_kept"] = sum(1 for e in wanted if e.get("kept"))
        todo = [e for e in wanted if not e.get("kept")]
        rows: list[dict[str, Any]] = []
        vols = {v.index: v for v in ctx.target.volumes}
        for index in sorted({int(e["source_volume"]) for e in todo}):
            mine = [e for e in todo if int(e["source_volume"]) == index]
            rows.extend(self._volume(ctx, vols.get(index), index, mine, job))
        earlier = [e for e in iter_files(ctx.run_dir, include_carved=True, volume_index=-1)]
        # Only the new files are screened: the earlier ones were, when they were kept.
        write_index(carved_path(ctx.run_dir), job.index_lines)
        failed = ""
        removed: dict[str, str] = {}
        try:
            removed = screen_carved(ctx, job.counts)
        except media.Escalated as exc:
            failed = str(exc)
        new = [e for e in iter_files(ctx.run_dir, include_carved=True, volume_index=-1)]
        write_index(carved_path(ctx.run_dir), [*earlier, *new])
        with open(ctx.workdir / INDEX_NAME, "w", encoding="utf-8", newline="\n") as fh:
            for entry in entries:
                fh.write(jsonio.dumps_line(entry) + "\n")
        counts = dict(sorted((k, v) for k, v in job.counts.items() if v))
        details = {"asked_ids": sorted(ids), "picked": sorted(kinds), "chosen": len(wanted)}
        if failed:
            return ModuleResult("failed", failed, counts, details)
        _emit(ctx, rows, removed)
        return ModuleResult("ok", counts=counts, details=details)

    @staticmethod
    def _volume(
        ctx: ModuleContext,
        vol: Volume | None,
        index: int,
        entries: list[dict[str, Any]],
        job: Job,
    ) -> list[dict[str, Any]]:
        why = ""
        if vol is None:
            why = f"the target has no volume {index} now"
        elif any(e.get("carve_method") != carveplan.IN_PLACE for e in entries):
            why = (
                "its sectors count from the start of a copy of the unused space that was "
                "deleted when carving ended, so they cannot be read again"
            )
        if why or vol is None:
            job.counts["chosen_failed"] += len(entries)
            return [_not_readable(index, e, why) for e in entries]
        rows: list[dict[str, Any]] = []
        done = 0
        try:
            with extract.volume_source(ctx, vol) as (source, _devices):
                record = {"method": carveplan.IN_PLACE}
                w = Pass(
                    ctx,
                    vol,
                    job,
                    record,
                    source,
                    "its recorded sectors",
                    ctx.tool_version("photorec"),
                )
                for entry in entries:
                    listed = {
                        "message": "",
                        "source_record": f"modules/carve/{INDEX_NAME}#id={entry['id']}",
                    }
                    rows.extend(_keep_chosen(w, entry, listed))
                    done += 1
        except extract.ExtractError as exc:
            left = entries[done:]
            job.counts["chosen_failed"] += len(left)
            rows.extend(_not_readable(index, e, str(exc)) for e in left)
        return rows


MORE = CarveMore()


MODULE = Carve()
