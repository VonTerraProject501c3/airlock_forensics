"""The run's home page (task 4J.4).

On 2026-12-02 a run finished after a night and nothing opened: the analyst had to look for the
report and the review page. The home page is written beside the run when it ends, opens by
itself, links what a browser can show, names what it cannot, and is reopened from the dock.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from test_viewer import Recorder, desktop

from forensic_analyze import homepage, review, viewer

__all__ = ["desktop"]


def _run(root: Path, case_id: str, name: str, **doc: Any) -> Path:
    run = root / "output" / "cases" / case_id / name
    run.mkdir(parents=True)
    base = {
        "status": "complete",
        "finished_utc": "2026-12-02T01:54:57Z",
        "case": {"case_id": case_id, "examiner": "Unit Examiner"},
        "target": {"model": "MODEL 5TB", "serial": "SER-1", "size_bytes": 5_000_947_302_400},
        "hashes": {"passes": 1, "after": {"sha256": "ab" * 32}},
        "integrity": {"ok": True, "problems": []},
        "modules": [
            {"name": "inventory", "title": "File list", "status": "ok", "findings": 4800000,
             "duration_s": 584.3, "reason": ""},
            {"name": "users", "title": "Users and accounts", "status": "skipped", "findings": 0,
             "duration_s": 0, "reason": "needs a ntfs volume"},
        ],
    }  # fmt: skip
    base.update(doc)
    (run / "run.json").write_text(json.dumps(base), encoding="utf-8")
    return run


@pytest.fixture
def run(airlock_env: Path) -> Path:
    r = _run(airlock_env, "CASE-1", "R-20261201T120000Z-1")
    (r / "report.html").write_text("<p>report</p>", encoding="utf-8")
    (r / "findings.csv").write_text("a,b\n" * 10, encoding="utf-8")
    (r / "findings.jsonl").write_text("{}\n" * 2000, encoding="utf-8")
    (r / "outputs.sha256").write_text("x\n", encoding="utf-8")
    (r / "outputs.sha256.sig").write_bytes(b"s")
    export = r / "modules" / "images" / "export"
    export.mkdir(parents=True)
    (export / "v0_1-128-1.png").write_bytes(b"p")
    return r


def test_the_page_links_the_report_the_review_and_the_small_files(
    run: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(homepage, "LINK_MAX_BYTES", 1000)  # findings.jsonl is 6,000 bytes
    page_dir = review.review_dir(run)
    page_dir.mkdir(parents=True)
    (page_dir / review.REVIEW_NAME).write_text("<p>review</p>", encoding="utf-8")
    out = homepage.build(run)
    assert out == page_dir / "index.html"
    page = out.read_text(encoding="utf-8")
    rel = "../../../cases/CASE-1/R-20261201T120000Z-1"
    assert f'<a class=big href="{rel}/report.html">Read the report</a>' in page
    assert '<a class=big href="review.html">Review the findings</a>' in page
    assert f'<a href="{rel}/findings.csv">findings.csv</a>' in page
    assert f'href="{rel}/findings.jsonl"' not in page  # too big for a browser: named only
    assert "findings.jsonl" in page and "Too big to open in a browser." in page
    assert "Complete at 2026-12-02T01:54:57Z (UTC)." in page
    assert "Drive SHA-256: " + "ab" * 32 in page and "Signed: outputs.sha256" in page
    assert "<td>File list</td><td>ok</td><td class=n>4,800,000</td><td class=n>about 10 min" in page
    assert "skipped (needs a ntfs volume)" in page
    assert "images: 1 file(s) in <code>modules/images/export</code>" in page
    assert "AIRLOCK ask the database" in page and "MODEL 5TB SER-1, 5.00 TB" in page
    assert "This is the only run of the case so far." in page


def test_other_runs_of_the_case_are_linked(run: Path, airlock_env: Path) -> None:
    other = _run(airlock_env, "CASE-1", "R-20261130T090000Z-2", status="stopped")
    (other / "report.html").write_text("r", encoding="utf-8")
    page = homepage.build(run).read_text(encoding="utf-8")
    assert '<a href="../../../cases/CASE-1/R-20261130T090000Z-2/report.html">' in page
    homepage.build(other)  # once it has a home page, that is linked instead
    page = homepage.build(run).read_text(encoding="utf-8")
    assert '<a href="../R-20261130T090000Z-2/index.html">R-20261130T090000Z-2</a>: stopped' in page


def test_while_the_drive_is_hashed_the_page_says_so(airlock_env: Path) -> None:
    r = _run(airlock_env, "CASE-2", "R-1", status="running", hashes={"passes": 1})
    page = homepage.build(r, hash_pending=True).read_text(encoding="utf-8")
    assert "The drive is still being hashed" in page
    assert "The report is written when the run ends" in page
    assert "AIRLOCK review findings" in page  # no review page yet: says where to get it


def test_every_value_is_escaped_and_filled_in_once(airlock_env: Path) -> None:
    r = _run(airlock_env, "C3", "R-1",
             case={"case_id": "<script>x</script>", "examiner": "__STEPS__ & co"})  # fmt: skip
    page = homepage.build(r).read_text(encoding="utf-8")
    assert "<script>" not in page and "&lt;script&gt;x&lt;/script&gt;" in page
    assert "Examiner: __STEPS__ &amp; co." in page  # a marker in a value is left as text
    assert "default-src 'none'" in page


def test_forensic_view_home_builds_both_pages_and_opens_the_home_page(
    desktop: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = _run(desktop, "CASE-4", "R-1")
    (r / "case.sqlite").write_bytes(b"SQLite format 3\x00")
    built: list[str] = []

    def fake_review(run_dir: Path) -> Path:
        built.append("review")
        out = review.review_dir(Path(run_dir)) / review.REVIEW_NAME
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("x", encoding="utf-8")
        return out

    monkeypatch.setattr(review, "build", fake_review)
    rec = Recorder()
    assert viewer.main(["--home", str(r)], run=rec) == 0
    (argv,) = rec.calls
    home = review.review_dir(r) / "index.html"
    assert argv[-1] == home.as_uri() and built == ["review"]
    props = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
    assert f"ReadOnlyPaths={home.parent}" in props and f"ReadOnlyPaths={r.resolve()}" in props
    assert "--wait" in argv
    assert 'href="review.html"' in home.read_text(encoding="utf-8")


def test_the_run_end_opens_the_page_without_waiting(desktop: Path) -> None:
    page = desktop / "index.html"
    page.write_text("x", encoding="utf-8")
    rec = Recorder()
    viewer.open_detached(page, [desktop], run=rec)
    (argv,) = rec.calls
    assert "--wait" not in argv and argv[-1] == page.as_uri()
    assert "PrivateNetwork=yes" in argv
