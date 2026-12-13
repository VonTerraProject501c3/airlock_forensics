"""Searching the text a run extracted (task 4L.3): every document's text and every transcript,
whole, in the database's full-text index and behind the review page's search box. Neutral
generated text only."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

import pytest
from test_findings_support import base_row

from forensic_analyze import export_sqlite, findings, review, signing, textindex

RUN = "R-20261203T120000Z-eeeeee"
LONG = "Filler about desks. " * 500 + "The invoice for the walnut cabinet is overdue."
HOSTILE = '<img src=x onerror="alert(1)"> chairs'

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def _row(**kw: Any) -> dict[str, Any]:
    return base_row(**{"source_tool": "pdftotext", "tool_version": "24", "parser": "x", **kw})


def _make_run(tmp_path: Path) -> Path:
    run = tmp_path / "out" / "cases" / "C-1" / RUN
    text_dir = run / "modules" / "documents" / "text"
    text_dir.mkdir(parents=True)
    (text_dir / "v0_7-128-1.pdf.txt").write_text(LONG, encoding="utf-8")
    trs = run / "modules" / "audio" / "transcripts"
    trs.mkdir(parents=True)
    (trs / "v0_9-128-1.m4a.txt").write_text("Meet me by the oak bench at noon.\n", encoding="utf-8")
    docs = [
        _row(
            category="documents",
            artifact_type="document_text",
            path="/Docs/ledger.pdf",
            message="Text extracted.",
            text=LONG[:2000],
            source_record="modules/documents/text/v0_7-128-1.pdf.txt#all",
        ),
        _row(
            category="documents",
            artifact_type="document_text",
            path=f"/Docs/{HOSTILE}.txt",
            message="Text extracted.",
            text=HOSTILE,
        ),
        _row(
            category="documents",
            artifact_type="ai_document_ocr",
            path="/Docs/scan.pdf",
            derivation="ai_generated",
            message="AI page.",
            text="EMPTY",
            model_id="m",
            model_sha256="a" * 64,
            prompt_sha256="b" * 64,
        ),
    ]
    audio = [
        _row(
            category="audio",
            artifact_type="ai_audio_transcript",
            path="/Audio/note.m4a",
            derivation="ai_generated",
            message="AI transcript.",
            text="Meet me by the oak",
            model_id="whisper",
            model_sha256="c" * 64,
            prompt_sha256="d" * 64,
            source_record="modules/audio/transcripts/v0_9-128-1.m4a.txt#all",
        ),
        _row(
            category="documents",
            artifact_type="document_metadata",
            path="/Docs/ledger.pdf",
            message="Document metadata: PDF.",
            text="walnut cabinet",
        ),  # not a text: no hit
    ]
    for module, part in (("documents", docs), ("audio", audio)):
        with findings.FindingsWriter(
            findings.part_path(run, module),
            run_id=RUN,
            evidence_id="EX-1",
            evidence_sha256="5" * 64,
            module=module,
        ) as w:
            for r in part:
                w.emit({k: v for k, v in r.items() if v is not None})
    findings.merge(run, ["documents", "audio"])
    export_sqlite.build(run)
    signing.hash_and_sign(run, run.parents[2])
    return run


def test_words_and_shards_match_the_page() -> None:
    assert textindex.words("Größe 2026 a ÉTÉ_x x" + "y" * 41) == {"größe", "2026", "été_x"}
    assert textindex.shard_key("chairs") == "6368" and textindex.shard_key("été") == "c3a974"


def test_every_text_is_whole_in_the_database(tmp_path: Path, airlock_env: Path) -> None:
    del airlock_env
    run = _make_run(tmp_path)
    con = sqlite3.connect(run / export_sqlite.SQLITE_NAME)
    texts = con.execute("SELECT path, kind, length(text) FROM texts ORDER BY text_id").fetchall()
    assert texts == [
        ("/Docs/ledger.pdf", "document_text", len(LONG)),  # whole, not the row's 2,000
        (f"/Docs/{HOSTILE}.txt", "document_text", len(HOSTILE)),
        ("/Audio/note.m4a", "ai_audio_transcript", 34),
    ]  # the model's "EMPTY" page and the metadata row are not texts
    hits = con.execute(
        "SELECT t.path, snippet(texts_fts, 0, '[', ']', '...', 4) FROM texts_fts "
        "JOIN texts t ON t.text_id = texts_fts.rowid WHERE texts_fts MATCH 'walnut cabinet'"
    ).fetchall()
    assert hits == [("/Docs/ledger.pdf", "...the [walnut] [cabinet] is...")]
    info = dict(con.execute("SELECT key, value FROM export_info"))
    assert (info["texts"], info["texts_fts"], info["texts_left_out"]) == ("3", "fts5", "0")


def test_the_total_is_capped_and_what_is_left_out_is_counted(monkeypatch) -> None:
    monkeypatch.setattr(textindex, "MAX_TOTAL_CHARS", 10)
    rows = [
        {"artifact_type": "document_text", "finding_id": f"F-{n:06d}", "text": "abcdef"}
        for n in range(3)
    ]
    stats: dict[str, int] = {}
    assert len(list(textindex.from_rows(rows, lambda _f: None, stats))) == 1
    assert stats["left_out"] == 2


def test_the_review_page_carries_the_word_index_in_parts(tmp_path: Path, airlock_env: Path):
    del airlock_env
    page = review.build(_make_run(tmp_path))
    html = page.read_text(encoding="utf-8")
    data = json.loads(re.search(r'id="data">(.*?)</script>', html, re.S).group(1))
    docs = data["texts"]["docs"]
    assert [d[1] for d in docs] == ["/Docs/ledger.pdf", f"/Docs/{HOSTILE}.txt", "/Audio/note.m4a"]
    assert "AI-generated" in docs[2][2] and docs[0][0].startswith("F-")
    shard = page.parent / review.DATA_DIR / f"ix-{textindex.shard_key('walnut')}.js"
    body = shard.read_text(encoding="utf-8")
    assert body.startswith('RV.ix("7761",') and '"walnut":[0]' in body
    assert "<img" not in "".join(p.read_text() for p in (page.parent / review.DATA_DIR).iterdir())


def _chrome() -> str | None:
    return shutil.which("google-chrome") or shutil.which("chromium-browser")


@pytest.mark.skipif(_chrome() is None, reason="needs a headless browser to run the page")
def test_the_search_box_lists_each_text_with_the_passage(tmp_path: Path, airlock_env: Path):
    del airlock_env
    page = review.build(_make_run(tmp_path))
    probe = page.with_name("probe.html")
    typed = (
        "<script>const q=document.getElementById('tq');q.value='WALNUT cab';"
        "q.dispatchEvent(new Event('input'));</script></body>"
    )
    probe.write_text(page.read_text(encoding="utf-8").replace("</body>", typed), encoding="utf-8")
    out = subprocess.run(
        [
            _chrome(),
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--allow-file-access-from-files",
            "--virtual-time-budget=5000",
            "--dump-dom",
            probe.as_uri(),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    ).stdout
    assert "1 texts contain every word" in out
    assert "<mark>walnut</mark> <mark>cab</mark>inet is overdue" in out
    assert "/Docs/ledger.pdf" in out and "oak bench" not in out
