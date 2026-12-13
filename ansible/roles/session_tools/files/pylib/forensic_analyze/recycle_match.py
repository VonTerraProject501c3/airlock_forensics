"""Carved finds that may be files the Recycle Bin lost (task 4I.29).

A Recycle Bin ``$I`` record keeps a deleted file's original path, size, deletion time and the
account that deleted it. When its content file (``$R``) is gone, carving may still find the
content, but without a name. ``matches`` pairs each such record with the carved finds on the
same volume (kept files, ``carved_file``, and index entries, ``carved_index_entry``) of exactly
the same size and the same kind (picture, video, audio, document: ``carve.EXT_FAMILY``). A pair
is a probable match: equal size and kind do not prove the two are one file. ``candidates`` says
how many carved finds fit the same record, so a size shared by many files is plain to see.

The records used are the built-in parser's (``airlock.recycle``), one per ``$I`` file; the text
that says the content is gone is the recycle module's own (``_r_text``).
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

GONE = ("Its content file ($R) is deleted.", "No content file ($R) was found.")
RECYCLE_PARSER = "airlock.recycle"
CARVED = ("carved_file", "carved_index_entry")
MAX_PER_RECORD = 20
_VOLUME = re.compile(r"^v(\d+):")
SAME_TYPE = "same size and type"
SAME_KIND = "same size and kind, another file type"


def _volume(inode_ref: Any) -> int | None:
    m = _VOLUME.match(str(inode_ref or ""))
    return int(m.group(1)) if m else None


def _ext(name: Any) -> str:
    stem, dot, ext = str(name or "").rpartition(".")
    ext = ext.lower()
    return {"jpeg": "jpg", "tif": "tiff", "mpeg": "mpg"}.get(ext, ext) if dot and stem else ""


def _family(ext: str) -> str:
    from forensic_analyze.modules.carve import EXT_FAMILY  # noqa: PLC0415 - heavy import

    return EXT_FAMILY.get(ext, "")


def matches(records: list[dict[str, Any]], carved: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Probable matches, in record order then carved order (both in finding order)."""
    by_size: dict[tuple[int | None, int], list[dict[str, Any]]] = defaultdict(list)
    for c in carved:
        if c.get("artifact_type") in CARVED and int(c.get("size_bytes") or 0) > 0:
            by_size[(_volume(c.get("inode_ref")), int(c["size_bytes"]))].append(c)
    out: list[dict[str, Any]] = []
    for r in records:
        msg = str(r.get("message") or "")
        size = int(r.get("size_bytes") or 0)
        if r.get("parser") != RECYCLE_PARSER or size <= 0 or not any(g in msg for g in GONE):
            continue
        ext = _ext(r.get("filename") or r.get("path"))
        fam = _family(ext)
        if not fam:
            continue  # a kind carving does not look for
        found = []
        for c in by_size.get((_volume(r.get("inode_ref")), size), []):
            cext = _ext(c.get("filename") or c.get("path"))
            if _family(cext) != fam:
                continue
            found.append((c, SAME_TYPE if cext == ext else SAME_KIND))
        for c, how in found[:MAX_PER_RECORD]:
            out.append(
                {
                    "recycle_finding_id": r.get("finding_id"),
                    "original_path": r.get("path"),
                    "deleted": r.get("datetime"),
                    "owner_sid": r.get("owner_sid"),
                    "size_bytes": size,
                    "kind": fam,
                    "carved_finding_id": c.get("finding_id"),
                    "carved_artifact": c.get("artifact_type"),
                    "carved_name": c.get("filename"),
                    "carved_sha256": c.get("sha256"),
                    "carved_record": c.get("source_record"),
                    "match": how,
                    "candidates": len(found),
                }
            )
    return out
