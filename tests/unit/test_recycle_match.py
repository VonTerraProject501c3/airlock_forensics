"""Carved finds matched to Recycle Bin records (task 4I.29).

In the 2026-11-29 review the Recycle Bin listed deleted pictures and videos whose content files
were gone, and nothing tied them to what carving could find. These tests build findings with
both kinds of row (made-up names and sizes) and check that a probable match needs the same
volume, the exact size and the same kind, and that a size shared by several finds says so.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from test_findings_support import base_row, write_parts

from evidence_report import inputs, render
from forensic_analyze import export_sqlite, findings, recycle_match

SID = "S-1-5-21-1-2-3-1001"


def _rec(name: str, size: int, gone: str = "deleted", vol: int = 0) -> dict[str, Any]:
    status = {
        "deleted": "Its content file ($R) is deleted.",
        "missing": "No content file ($R) was found.",
        "present": "Its content file ($R) is present.",
    }[gone]
    return base_row(
        category="recycle_bin",
        artifact_type="recycle_bin_entry",
        source_tool="forensic-analyze",
        tool_version="recycle 1",
        parser="airlock.recycle",
        message=f"Recycle bin record: a file was moved to the recycle bin by account SID {SID}. "
        + status,
        path=f"C:\\Users\\kim\\Pictures\\{name}",
        filename=name,
        size_bytes=size,
        owner_sid=SID,
        datetime="2024-05-12T15:06:40Z",
        timestamp_desc="Deletion Time",
        tz_basis="utc",
        inode_ref=f"v{vol}:200-1",
        allocated=True,
    )


def _carved(name: str, size: int, vol: int = 0, kind: str = "carved_file") -> dict[str, Any]:
    return base_row(
        category="carve",
        artifact_type=kind,
        source_tool="photorec",
        tool_version="7.2",
        parser="photorec",
        message="File carved by PhotoRec.",
        filename=name,
        path=f"/modules/carve/carved/v{vol}/{name}" if kind == "carved_file" else None,
        size_bytes=size,
        sha256="a" * 64,
        inode_ref=f"v{vol}:carved",
        allocated=False,
    )


def test_matches_need_the_same_volume_size_and_kind() -> None:
    records = [
        {**_rec("holiday.jpg", 5000), "finding_id": "F-000001"},
        {**_rec("kept.jpg", 7000, gone="present"), "finding_id": "F-000002"},  # content is there
        {**_rec("clip.mp4", 9000, gone="missing"), "finding_id": "F-000003"},
        {**_rec("notes.xyz", 5000), "finding_id": "F-000004"},  # a kind carving does not find
    ]
    carved = [
        {**_carved("f0001.jpg", 5000), "finding_id": "F-000010"},
        {**_carved("f0002.png", 5000), "finding_id": "F-000011"},  # picture, another type
        {**_carved("f0003.jpg", 5001), "finding_id": "F-000012"},  # one byte off
        {**_carved("f0004.jpg", 5000, vol=1), "finding_id": "F-000013"},  # another volume
        {**_carved("f0005.mov", 7000), "finding_id": "F-000014"},
        {**_carved("f0006.mp4", 9000, kind="carved_index_entry"), "finding_id": "F-000015"},
        {**_carved("f0007.mp3", 9000), "finding_id": "F-000016"},  # audio, not video
    ]
    got = [
        (m["recycle_finding_id"], m["carved_finding_id"], m["match"], m["candidates"])
        for m in recycle_match.matches(records, carved)
    ]
    assert got == [
        ("F-000001", "F-000010", recycle_match.SAME_TYPE, 2),
        ("F-000001", "F-000011", recycle_match.SAME_KIND, 2),
        ("F-000003", "F-000015", recycle_match.SAME_TYPE, 1),
    ]


def test_other_parsers_rows_are_not_matched_twice() -> None:
    rec = {**_rec("a.jpg", 10), "finding_id": "F-1", "parser": "rbcmd"}
    assert recycle_match.matches([rec], [{**_carved("f.jpg", 10), "finding_id": "F-2"}]) == []


def test_case_sqlite_and_the_report_list_probable_matches(tmp_path: Path) -> None:
    write_parts(
        tmp_path,
        {
            "recycle_bin": [_rec("holiday.jpeg", 5000), _rec("other.jpg", 6000, gone="present")],
            "carve": [_carved("f0001.jpg", 5000)],
        },
    )
    findings.merge(tmp_path, ["recycle_bin", "carve"])
    db = export_sqlite.build(tmp_path)
    con = sqlite3.connect(db)
    rows = con.execute(
        "SELECT original_path, size_bytes, kind, carved_name, match, candidates "
        "FROM recycle_carved_matches"
    ).fetchall()
    con.close()
    # jpeg and jpg are one type.
    assert rows == [
        ("C:\\Users\\kim\\Pictures\\holiday.jpeg", 5000, "images", "f0001.jpg",
         recycle_match.SAME_TYPE, 1),
    ]  # fmt: skip
    with inputs.CaseDB(db) as cdb:
        text = "\n".join(b.md() for b in render._recycle_match_blocks(cdb))
    assert "Deleted files the carving may have found" in text
    assert "holiday.jpeg" in text and "probable match, not proof" in text
