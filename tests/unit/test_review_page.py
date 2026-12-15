"""The review window (task 4I.27).

In the 2026-11-29 review the analyst had no way to see what was found: the report has counts, the
ask window has rows, and no window showed a picture. The review page shows files by category
with their details, and a grid of pictures in which a picture appears only when screening cleared
it and its kept copy is in the run's signed list with the SHA-256 the findings record. Generated
neutral pictures only.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from test_findings_support import base_row

from forensic_analyze import export_sqlite, findings, inventory_index, review, signing, viewer

NEUTRAL = Path(__file__).resolve().parents[1] / "fixtures" / "ai" / "neutral"
RUN = "R-20261130T150000Z-dddddd"
HOSTILE = '<img src=x onerror="alert(1)">.png'
pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _screen(path: str, flagged: bool, sha: str | None = None) -> dict[str, Any]:
    return base_row(
        sha256=sha,
        category="images",
        artifact_type="screen_nudity",
        derivation="ai_generated",
        source_tool="nudenet",
        tool_version="3",
        parser="airlock_ai.screen",
        message="Screening result.",
        path=path,
        inode_ref=None,
        score=0.9 if flagged else 0.01,
        threshold=0.3,
        label="nudity" if flagged else "neutral",
        sensitive_flag=flagged,
        model_id="nudenet",
        model_sha256="a" * 64,
        prompt_sha256="b" * 64,
    )


def _make_run(tmp_path: Path) -> Path:
    run = tmp_path / "out" / "cases" / "C-1" / RUN
    pics = {
        "/Users/u/Pictures/a.png": ("landscape.png", 100, "clear"),
        "/Users/u/Pictures/b.png": ("shapes-squares.png", 101, "flag"),
        "/Users/u/Pictures/c.png": ("text-render.png", 102, "none"),
        f"/Users/u/Pictures/{HOSTILE}": ("shapes-circle.png", 103, "clear"),
    }
    entries, rows, shots = [], [], []
    export = run / "modules" / "images" / "export"
    export.mkdir(parents=True)
    for path, (fixture, n, how) in pics.items():
        src = NEUTRAL / fixture
        entries.append({"volume_index": 0, "inode": f"{n}-128-1", "path": path,
                        "size_bytes": src.stat().st_size, "allocated": True, "deleted": False,
                        "mtime": None, "atime": None, "ctime": None, "crtime": None,
                        "inode_ref": f"v0:{n}-1"})  # fmt: skip
        rows.append(
            base_row(path=path, filename=path.rsplit("/", 1)[-1], inode_ref=f"v0:{n}-1",
                     size_bytes=src.stat().st_size, allocated=True, sha256=_sha(src),
                     owner_sid="S-1-5-21-1-2-3-1001", message="File, allocated.")
        )  # fmt: skip
        if how != "none":
            shots.append(_screen(path, how == "flag", _sha(src)))
        if how == "clear":
            shutil.copyfile(src, export / f"v0_{n}-128-1.png")
    # Task 4J.5: kept copies of other kinds, one a browser shows (PDF), one it does not (DOCX).
    docs = run / "modules" / "documents" / "export"
    docs.mkdir(parents=True)
    for n, name, body in ((104, "r.pdf", b"%PDF-1.4\n\n"), (105, "s.docx", b"PK\x03\x04docx")):
        path = f"/Users/u/Documents/{name}"
        state = "deleted" if n == 104 else "allocated"
        (docs / f"v0_{n}-128-1.{name.rsplit('.', 1)[1]}").write_bytes(body)
        entries.append({"volume_index": 0, "inode": f"{n}-128-1", "path": path,
                        "size_bytes": len(body), "allocated": n == 105, "deleted": n == 104,
                        "mtime": None, "atime": None, "ctime": None, "crtime": None,
                        "inode_ref": f"v0:{n}-1"})  # fmt: skip
        rows.append(base_row(path=path, filename=name, inode_ref=f"v0:{n}-1",
                             size_bytes=len(body), allocated=n == 105,
                             sha256=hashlib.sha256(body).hexdigest(),
                             message=f"File, {state}."))  # fmt: skip
    thumbs = export / "thumbnails"
    thumbs.mkdir()
    kept = thumbs / "v0_200-128-1_000001.png"
    shutil.copyfile(NEUTRAL / "shapes-triangle.png", kept)
    shots.append(
        base_row(category="images", artifact_type="thumbnail", source_tool="forensic-analyze",
                 tool_version="airlock thumbcache 1", parser="airlock.thumbcache",
                 message="Picture from a thumbnail cache. Screened and cleared.",
                 path="/Users/u/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db",
                 sha256=_sha(kept), size_bytes=kept.stat().st_size, allocated=True,
                 text=json.dumps({"entry": "0000000000001000",
                                  "kept_copy": kept.relative_to(run).as_posix()}))
    )  # fmt: skip
    # Task 4O.1: a thumbnail the models flagged (no kept copy) and its two screening rows.
    gone = hashlib.sha256(b"a flagged thumbnail").hexdigest()
    shots.append(
        base_row(category="images", artifact_type="thumbnail", source_tool="forensic-analyze",
                 tool_version="airlock thumbcache 1", parser="airlock.thumbcache",
                 message="Picture from a thumbnail cache. Flagged by the screening models.",
                 path="/Users/u/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db",
                 sha256=gone, size_bytes=900, allocated=True,
                 text=json.dumps({"entry": "0000000000002000"}))
    )  # fmt: skip
    shots.append(_screen("/Users/u/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db",
                         False, gone))  # fmt: skip
    shots.append(
        base_row(sha256=gone, category="images", artifact_type="screen_labels",
                 derivation="ai_generated", source_tool="SigLIP", tool_version="so400m",
                 parser="airlock_ai.screen", message="Screening result.",
                 path="/Users/u/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db",
                 score=0.0042, threshold=0.001, label="sexual activity", sensitive_flag=True,
                 text="blood=0.0000; sexual activity=0.0042", model_id="siglip",
                 model_sha256="c" * 64, prompt_sha256="b" * 64)
    )  # fmt: skip
    inventory_index.write_index(inventory_index.index_path(run), entries)
    for module, part in (("inventory", rows), ("images", shots)):
        with findings.FindingsWriter(findings.part_path(run, module), run_id=RUN,
                                     evidence_id="EX-1", evidence_sha256="5" * 64,
                                     module=module) as w:  # fmt: skip
            for r in part:
                w.emit({k: v for k, v in r.items() if v is not None})
    findings.merge(run, ["inventory", "images"])
    export_sqlite.build(run)
    signing.hash_and_sign(run, run.parents[2])
    return run


def _data(page: Path) -> dict[str, Any]:
    text = page.read_text(encoding="utf-8")
    m = re.search(r'<script type="application/json" id="data">(.*?)</script>', text, re.S)
    assert m
    doc = json.loads(m.group(1))
    doc["rows"] = []
    for n in range(len(doc["parts"])):
        part = (page.parent / review.part_name(n)).read_text(encoding="utf-8")
        assert part.startswith(f"RV.part({n},") and part.endswith(");\n")
        doc["rows"] += json.loads(part[len(f"RV.part({n},") : -3])
    doc["by_name"] = {r[doc["fields"].index("name")]: r for r in doc["rows"]}
    return doc


def _get(doc: dict[str, Any], name: str, field: str) -> Any:
    return doc["by_name"][name][doc["fields"].index(field)]


def test_only_cleared_verified_pictures_are_shown(tmp_path: Path, airlock_env: Path) -> None:
    del airlock_env
    run = _make_run(tmp_path)
    page = review.build(run)
    assert page == tmp_path / "out" / "review" / "C-1" / RUN / "review.html"
    doc = _data(page)
    assert doc["signed"] is True
    assert _get(doc, "a.png", "pic") == "shown"
    src = _get(doc, "a.png", "src")
    assert (page.parent / src).resolve() == run / "modules/images/export/v0_100-128-1.png"
    assert _get(doc, "b.png", "pic") == "flagged" and _get(doc, "b.png", "src") == ""
    assert _get(doc, "c.png", "pic") == "not_screened" and _get(doc, "c.png", "src") == ""
    assert _get(doc, "r.pdf", "pic") == "" and "deleted" in _get(doc, "r.pdf", "cats")
    assert "documents" in _get(doc, "r.pdf", "cats")
    thumb = _get(doc, "entry 0000000000001000", "pic")
    assert thumb == "shown" and "thumbs" in _get(doc, "entry 0000000000001000", "cats")
    assert "flagged" in _get(doc, "b.png", "cats")


def test_evidence_text_is_never_markup(tmp_path: Path, airlock_env: Path) -> None:
    del airlock_env
    page = review.build(_make_run(tmp_path))
    text = (page.parent / review.part_name(0)).read_text(encoding="utf-8")
    assert "onerror" in text  # the name is there, as data
    assert "<img src=x" not in text and "<img src=x" not in page.read_text(encoding="utf-8")
    assert _get(_data(page), HOSTILE, "pic") == "shown"
    assert "innerHTML" not in review.PAGE and "insertAdjacentHTML" not in review.PAGE


def test_a_changed_copy_or_an_unsigned_run_shows_no_picture(
    tmp_path: Path, airlock_env: Path
) -> None:
    del airlock_env
    run = _make_run(tmp_path)
    copy = run / "modules/images/export/v0_100-128-1.png"
    copy.write_bytes((NEUTRAL / "shapes-squares.png").read_bytes())  # same name, other picture
    signing.hash_and_sign(run, run.parents[2])  # even a fresh list no longer matches the finding
    assert _get(_data(review.build(run)), "a.png", "pic") == "not_verified"
    (run / signing.SIG_NAME).write_bytes(b"\0" * 64)
    doc = _data(review.build(run))
    assert doc["signed"] is False
    assert {r[doc["fields"].index("pic")] for r in doc["rows"]} <= {"", "unsigned", "flagged",
                                                                    "not_screened"}  # fmt: skip


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node to check the script")
def test_the_page_script_parses(tmp_path: Path) -> None:
    script = review.PAGE.split('<script>\n"use strict";', 1)[1].split("</script>", 1)[0]
    js = tmp_path / "page.js"
    js.write_text('"use strict";' + script, encoding="utf-8")
    subprocess.run(["node", "--check", str(js)], check=True, capture_output=True)


def test_viewer_opens_the_review_page_read_only(tmp_path: Path, airlock_env: Path) -> None:
    del airlock_env
    run = _make_run(tmp_path)
    page, run_dir = viewer.review_page(run)
    assert page.name == "review.html" and run_dir == run
    user = type("U", (), {"pw_uid": 1000, "pw_gid": 1000})()
    argv = viewer.unit_argv(page, user, {"DISPLAY": ":0"}, [run_dir])  # type: ignore[arg-type]
    assert f"ReadOnlyPaths={page.parent}" in argv and f"ReadOnlyPaths={run}" in argv
    assert "PrivateNetwork=yes" in argv
    assert argv[-1] == page.as_uri() and "--private-instance" in argv


def test_each_file_says_where_it_is_and_links_a_kept_copy_the_viewer_shows(
    tmp_path: Path, airlock_env: Path
) -> None:
    """Task 4J.5: the details name the place on the drive and link the kept copy when it is in
    the signed list, cleared where screening applies, and of a kind the viewer shows itself."""
    run = _make_run(tmp_path)
    doc = _data(review.build(run))
    base = f"../../../cases/C-1/{RUN}"
    assert _get(doc, "r.pdf", "where") == "volume 0, metadata address 104-128-1"
    assert _get(doc, "r.pdf", "copy") == f"{base}/modules/documents/export/v0_104-128-1.pdf"
    assert _get(doc, "r.pdf", "copy_note").startswith("Kept copy, in the signed list: modules/")
    assert _get(doc, "s.docx", "copy") == ""  # a browser would save it, not show it
    assert _get(doc, "s.docx", "copy_note") == (
        "A copy is kept in the run folder: modules/documents/export/v0_105-128-1.docx"
    )
    assert _get(doc, "a.png", "copy") == f"{base}/modules/images/export/v0_100-128-1.png"
    assert _get(doc, "b.png", "copy") == ""  # flagged: no copy kept, never linked
    assert "Open the file of the selected row" in doc["open_hint"]
    page = (review.review_dir(run) / review.REVIEW_NAME).read_text(encoding="utf-8")
    assert 'window.addEventListener("hashchange",jump)' in page  # review.html#F-000001 opens it


def test_a_kept_copy_that_screening_did_not_clear_is_not_linked(
    tmp_path: Path, airlock_env: Path
) -> None:
    run = tmp_path / "plain-run"
    run.mkdir()
    (run / "x.png").write_bytes(b"p")
    checker = review._Checker.__new__(review._Checker)
    checker.run_dir, checker.signed = run, True
    checker.digests = {"x.png": hashlib.sha256(b"p").hexdigest()}
    row = {"sha256": checker.digests["x.png"], "size_bytes": 1, "sensitive_flag": None}
    link, note = review._kept_copy(checker, (run, run), "x.png", row, ["all", "pictures"])
    assert link == "" and "screening did not clear it" in note
    row["sensitive_flag"] = 0
    assert review._kept_copy(checker, (run, run), "x.png", row, ["all", "pictures"])[0] == "x.png"


def test_the_file_list_is_loaded_in_parts_beside_the_page(
    tmp_path: Path, airlock_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task 4J.14: on the 2026-12-01 run the inline file list made a 63 MB page. The page now
    holds the counts and which parts hold each category; the rows are in scripts beside it."""
    del airlock_env
    run = _make_run(tmp_path)
    whole = _data(review.build(run))
    assert len(whole["parts"]) == 1
    monkeypatch.setattr(review, "PART_ROWS", 3)
    page = review.build(run)
    doc = _data(page)
    assert doc["rows"] == whole["rows"] and len(doc["parts"]) == 3  # 8 rows: 3 + 3 + 2
    assert doc["rows_on_page"] == 8 and doc["counts"]["pictures"] == 6
    assert sum(p.get("documents", 0) for p in doc["parts"]) == doc["counts"]["documents"] == 2
    assert doc["exts"] == ["docx", "pdf", "png"] and doc["owners"] == ["S-1-5-21-1-2-3-1001"]
    assert '"rows":' not in page.read_text(encoding="utf-8")
    monkeypatch.setattr(review, "PART_ROWS", 100)
    review.build(run)  # fewer parts: the old ones go
    assert sorted(p.name for p in (page.parent / review.DATA_DIR).iterdir()) == ["part-0000.js"]
    assert not list(page.parent.glob(".review-data*"))


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node to run the parts")
def test_each_part_hands_its_rows_to_the_page(tmp_path: Path, airlock_env: Path) -> None:
    del airlock_env
    page = review.build(_make_run(tmp_path))
    part = page.parent / review.part_name(0)
    js = "const RV={part:(n,r)=>console.log(n,r.length)};" + part.read_text(encoding="utf-8")
    out = subprocess.run(["node", "-e", js], check=True, capture_output=True, text=True).stdout
    assert out == f"0 {len(_data(page)['rows'])}\n"


def test_every_picture_says_why_it_was_flagged_or_cleared(
    tmp_path: Path, airlock_env: Path
) -> None:
    """Task 4O.1: on the 2026-12-14 review, flagged thumbnails said only "not shown"; the
    scores the run recorded were in no pane."""
    del airlock_env
    doc = _data(review.build(_make_run(tmp_path)))
    assert _get(doc, "b.png", "why") == "nudity detector 0.90 \u2265 0.30"
    lines = _get(doc, "b.png", "screening")
    assert lines and "score 0.900, threshold 0.300, at or over the threshold" in lines[0]
    cleared = _get(doc, "a.png", "screening")
    assert _get(doc, "a.png", "why") == "" and "under the threshold" in cleared[0]
    name = "entry 0000000000002000"
    assert _get(doc, name, "pic") == "flagged" and _get(doc, name, "flag") == 1
    assert _get(doc, name, "why") == "label sexual activity 0.0042 \u2265 0.0010"
    assert any("Every label: blood=0.0000; sexual activity=0.0042." in x
               for x in _get(doc, name, "screening"))  # fmt: skip
    assert "4B.16" in doc["screen_note"]
