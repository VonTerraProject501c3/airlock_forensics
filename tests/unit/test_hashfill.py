"""The drive's hash is filled into results written before it was taken (task 4J.9).

On the 2026-12-01 run writing several million rows again only to put the hash in took 19.5
minutes. Filling it in place gives byte-identical files.
"""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from pathlib import Path

import pytest
from test_findings_support import base_row

from forensic_analyze import export_bodyfile, export_csv, export_sqlite, findings, hashfill
from forensic_analyze.api import EVIDENCE_HASH_PENDING

RUN = "R-20261202T000000Z-abcdef"
SHA = hashlib.sha256(b"the drive").hexdigest()
TRAP = '"evidence_sha256":"' + EVIDENCE_HASH_PENDING + '"'  # in evidence text: never changed


def _run(root: Path) -> Path:
    run = root / RUN
    run.mkdir(parents=True)
    with findings.FindingsWriter(findings.part_path(run, "inventory"), run_id=RUN,
                                 evidence_id="EX-1", evidence_sha256=EVIDENCE_HASH_PENDING,
                                 module="inventory") as w:  # fmt: skip
        for i in range(300):
            w.emit(base_row(path=f"/d/f{i}, \"q\".txt", filename=f"f{i}.txt",
                            inode_ref=f"v0:{i + 5}-1", size_bytes=i, allocated=i % 3 > 0,
                            datetime="2024-03-01T10:00:00Z", timestamp_desc="modified",
                            message=TRAP if i == 7 else "=cmd|' /C calc'!A0"))  # fmt: skip
    return run


def _export(run: Path, sha: str) -> None:
    findings.merge(run, ["inventory"], evidence_sha256=sha)
    for mod in (export_csv, export_sqlite, export_bodyfile):
        mod.build(run)


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_filling_in_place_gives_the_same_files_as_writing_them_again(tmp_path: Path) -> None:
    first = _run(tmp_path / "a")
    _export(first, EVIDENCE_HASH_PENDING)
    again = tmp_path / "b" / RUN
    shutil.copytree(first, again)
    _export(again, SHA)  # the old way: everything written again
    done = hashfill.fill(first, SHA, 300)
    assert done.rows == 300 and set(done.seconds) == {"findings.jsonl", "case.sqlite",
                                                       "findings.csv"}  # fmt: skip
    for name in ("findings.jsonl", "findings.csv", "findings.bodyfile"):
        assert _sha(first / name) == _sha(again / name), name
    rows = [sqlite3.connect(r / "case.sqlite").execute(
        "SELECT finding_id, evidence_sha256, message FROM findings ORDER BY finding_id"
    ).fetchall() for r in (first, again)]  # fmt: skip
    assert rows[0] == rows[1] and {r[1] for r in rows[0]} == {SHA}
    assert any(TRAP in r[2] for r in rows[0])  # the text that looks like the field is unchanged


def test_a_count_that_does_not_match_is_refused(tmp_path: Path) -> None:
    run = _run(tmp_path)
    _export(run, EVIDENCE_HASH_PENDING)
    with pytest.raises(hashfill.FillError, match="301 expected"):
        hashfill.fill(run, SHA, 301)
    with pytest.raises(hashfill.FillError, match="not a drive hash"):
        hashfill.fill(run, EVIDENCE_HASH_PENDING, 300)
    (run / "findings.csv").unlink()
    with pytest.raises(hashfill.FillError, match="not there"):
        hashfill.fill(run, SHA, 0)
