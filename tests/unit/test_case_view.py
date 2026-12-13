"""The case's runs laid together (task 4K.5).

On 2026-12-02 review asked that runs build on one another and be seen laid on top of one
another. A later run that only screens pictures reuses the earlier run's file list (4K.4)
and has no file rows of its own; laid together, its screening lands on the files the earlier run
listed. Generated neutral pictures only.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from test_findings_support import base_row
from test_review_page import NEUTRAL, _data, _screen, _sha

from forensic_analyze import (
    casepage,
    caserecord,
    caseview,
    export_sqlite,
    findings,
    inventory_index,
    review,
    signing,
)

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
LIST_RUN, PICS_RUN, AGAIN_RUN = (
    "R-20261201T120000Z-500001",
    "R-20261203T090000Z-a1b2c3",
    "R-20261204T090000Z-d4e5f6",
)
DRIVE = {"kind": "device", "model": "MODEL 5TB", "serial": "SER-1", "size_bytes": 5_000_947_302_400,
         "sample": {"sha256": "c" * 64, "bytes_each_end": 1048576}}  # fmt: skip
PICS = {"a.png": (100, "landscape.png"), "b.png": (101, "shapes-squares.png")}
ENTRIES = [
    {"volume_index": 0, "inode": f"{n}-128-1", "path": f"/Users/u/Pictures/{name}",
     "size_bytes": (NEUTRAL / fx).stat().st_size, "allocated": True, "deleted": False,
     "mtime": None, "atime": None, "ctime": None, "crtime": None, "inode_ref": f"v0:{n}-1"}
    for name, (n, fx) in PICS.items()
]  # fmt: skip


def _run(case: Path, run_id: str, step: str, rows: list[dict[str, Any]], **doc: Any) -> Path:
    run = case / run_id
    inventory_index.write_index(inventory_index.index_path(run), ENTRIES)
    with findings.FindingsWriter(findings.part_path(run, step), run_id=run_id, evidence_id="EX-1",
                                 evidence_sha256="5" * 64, module=step) as w:  # fmt: skip
        for r in rows:
            w.emit({k: v for k, v in r.items() if v is not None})
    findings.merge(run, [step])
    export_sqlite.build(run)
    base = {"run_id": run_id, "status": "complete", "target": DRIVE,
            "finished_utc": f"{run_id[2:6]}-{run_id[6:8]}-{run_id[8:10]}T12:00:00Z",
            "hashes": {"passes": 1, "after": {"sha256": "a" * 64, "complete": True}},
            "modules": [{"name": step, "title": step.title(), "status": "ok",
                         "findings": len(rows), "order": 10}],
            "findings": {"rows": len(rows)}}  # fmt: skip
    base.update(doc)
    (run / "run.json").write_text(json.dumps(base), encoding="utf-8")
    signing.hash_and_sign(run, case.parents[1])
    return run


def _list_rows() -> list[dict[str, Any]]:
    return [
        base_row(path=e["path"], filename=e["path"].rsplit("/", 1)[-1], inode_ref=e["inode_ref"],
                 size_bytes=e["size_bytes"], allocated=True, owner_sid="S-1-5-21-1-2-3-1001",
                 sha256=_sha(NEUTRAL / PICS[e["path"].rsplit("/", 1)[-1]][1]),
                 message="File, allocated.")
        for e in ENTRIES
    ]  # fmt: skip


def _pics_run(case: Path, run_id: str, flag_b: bool) -> Path:
    export = case / run_id / "modules" / "images" / "export"
    export.mkdir(parents=True)
    for name, (n, fx) in PICS.items():
        if name == "a.png" or not flag_b:
            shutil.copyfile(NEUTRAL / fx, export / f"v0_{n}-128-1.png")
    rows = [_screen("/Users/u/Pictures/a.png", False), _screen("/Users/u/Pictures/b.png", flag_b)]
    return _run(case, run_id, "images", rows, hashes={"method": "anchor", "anchor": LIST_RUN},
                inputs_from=[{"what": "file list", "run_id": LIST_RUN}])  # fmt: skip


@pytest.fixture
def case(tmp_path: Path, airlock_env: Path) -> Path:
    del airlock_env
    d = tmp_path / "out" / "cases" / "CASE-1"
    _run(d, LIST_RUN, "inventory", _list_rows())
    return d


def _files(db: Path) -> dict[str, dict[str, Any]]:
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    try:
        return {r["filename"]: dict(r) for r in con.execute("SELECT * FROM v_files")}
    finally:
        con.close()


def test_one_run_is_its_own_case_view(case: Path) -> None:
    assert caseview.build_all(case) is None
    assert not caseview.db_path(case).exists()


def test_a_later_run_s_screening_lands_on_the_files_the_first_run_listed(case: Path) -> None:
    pics = _pics_run(case, PICS_RUN, flag_b=True)
    own = _files(pics / export_sqlite.SQLITE_NAME)
    assert own == {}  # the pictures run alone has no file rows: it reused the file list
    assert _data(review.build(pics))["inputs_from"] == [LIST_RUN]  # its page says where to look
    page = caseview.build_all(case)
    assert page == case.parents[1] / "review" / "CASE-1" / "review.html"
    files = _files(caseview.db_path(case))
    a, b = files["a.png"], files["b.png"]
    assert a["owner_sid"] == "S-1-5-21-1-2-3-1001" and a["sensitive_flag"] == 0  # both runs
    assert b["sensitive_flag"] == 1 and b["flag_labels"] == "nudity"
    assert a["finding_ids"].split() == [f"{LIST_RUN}/F-000001", f"{PICS_RUN}/F-000001"]
    doc = _data(page)
    assert doc["runs"] == [LIST_RUN, PICS_RUN]
    get = lambda name, f: doc["by_name"][name][doc["fields"].index(f)]  # noqa: E731
    assert get("a.png", "pic") == "shown" and get("a.png", "runs") == f"{LIST_RUN} {PICS_RUN}"
    src = (page.parent / get("a.png", "src")).resolve()
    assert src == pics / "modules/images/export/v0_100-128-1.png"
    assert get("a.png", "where") == "volume 0, metadata address 100-128-1"
    assert get("b.png", "pic") == "flagged" and get("b.png", "src") == ""
    con = sqlite3.connect(caseview.db_path(case))
    try:
        assert con.execute("SELECT run_id, layer, steps FROM layers").fetchall() == [
            (LIST_RUN, 1, "inventory"), (PICS_RUN, 1, "images")]  # fmt: skip
        assert "findings" not in {r[0] for r in con.execute("SELECT name FROM sqlite_master")}
    finally:
        con.close()
    home = casepage.build(case).read_text(encoding="utf-8")
    assert '<a class=big href="review.html">Review everything the case holds</a>' in home


def test_a_step_done_again_replaces_the_earlier_run_s_result(case: Path) -> None:
    _pics_run(case, PICS_RUN, flag_b=True)
    again = _pics_run(case, AGAIN_RUN, flag_b=False)
    page = caseview.build_all(case)
    assert page is not None
    files = _files(caseview.db_path(case))
    assert files["b.png"]["sensitive_flag"] == 0  # only the newer screening, not both
    assert PICS_RUN not in files["b.png"]["finding_ids"]
    con = sqlite3.connect(caseview.db_path(case))
    try:
        rows = con.execute("SELECT run_id, layer, why FROM layers ORDER BY rowid").fetchall()
    finally:
        con.close()
    assert rows[1] == (PICS_RUN, 0, "every step it ran has a later result")
    doc = _data(page)
    src = doc["by_name"]["b.png"][doc["fields"].index("src")]
    assert (page.parent / src).resolve() == again / "modules/images/export/v0_101-128-1.png"


def test_a_run_whose_findings_do_not_verify_is_not_laid_on(case: Path) -> None:
    pics = _pics_run(case, PICS_RUN, flag_b=True)
    assert caseview.build_all(case) is not None
    with (pics / findings.FINDINGS_NAME).open("a", encoding="utf-8") as fh:
        fh.write("\n")  # changed after signing
    lay = caseview.layers(case.resolve(), caserecord.build(case))
    assert lay[1]["layer"] is False and lay[1]["why"].startswith("changed: findings.jsonl")
    assert caseview.build_all(case) is None  # one run left: no combined view, the old one goes
    review_dir = caseview.db_path(case).parent
    assert not (review_dir / "review.html").exists() and not (review_dir / "review-data").exists()


def test_the_case_s_texts_are_searched_together(case: Path) -> None:
    """Task 4L.3: a later run's document text is in the case database's full-text index, its
    finding ID carrying its run, and the text is read whole from that run's folder."""
    text = case / PICS_RUN / "modules" / "documents" / "text" / "v0_100-128-1.txt.txt"
    text.parent.mkdir(parents=True)
    text.write_text("Minutes: the walnut cabinet goes to the archive room.", encoding="utf-8")
    row = base_row(category="documents", artifact_type="document_text", source_tool="read",
                   tool_version="python", parser="x", message="Text extracted.",
                   path="/Users/u/Pictures/a.png", text="Minutes:",
                   source_record="modules/documents/text/v0_100-128-1.txt.txt#all")  # fmt: skip
    _run(case, PICS_RUN, "documents", [row], hashes={"method": "anchor", "anchor": LIST_RUN},
         inputs_from=[{"what": "file list", "run_id": LIST_RUN}])  # fmt: skip
    page = caseview.build_all(case)
    con = sqlite3.connect(caseview.db_path(case))
    try:
        hits = con.execute(
            "SELECT t.finding_id FROM texts_fts JOIN texts t ON t.text_id = texts_fts.rowid "
            "WHERE texts_fts MATCH 'archive'"
        ).fetchall()
    finally:
        con.close()
    assert hits == [(f"{PICS_RUN}/F-000001",)]
    docs = json.loads(
        page.read_text(encoding="utf-8").split('id="data">', 1)[1].split("</script>", 1)[0]
    )["texts"]["docs"]
    assert docs[0][0] == f"{PICS_RUN}/F-000001"
